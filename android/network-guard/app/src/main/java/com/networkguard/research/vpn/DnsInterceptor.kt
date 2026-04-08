package com.networkguard.research.vpn

import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Intercepts DNS queries arriving on the TUN interface.
 *
 * Flow:
 *   1. System sends DNS query to our fake DNS server IP (routed through TUN)
 *   2. We read the raw IP/UDP packet from TUN fd
 *   3. Parse the DNS query → extract QNAME
 *   4. If domain is blocked → craft NXDOMAIN response
 *   5. If allowed → forward to real upstream via protected DatagramSocket
 *   6. Wrap response in IP/UDP headers, write back to TUN fd
 *
 * DNS packet format (simplified): header (12 bytes) then QNAME / RRs.
 *   Transaction ID, Flags, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT, then sections.
 */
class DnsInterceptor(
    private val blockedDomains: () -> Set<String>,
    private val upstreamDns: String = "8.8.8.8",
    private val upstreamDnsAlt: String = "1.1.1.1"
) {
    companion object {
        private const val TAG = "DnsInterceptor"
        private const val DNS_PORT = 53
        private const val DNS_TIMEOUT_MS = 5000
        private const val MAX_DNS_PACKET = 512

        // DNS header offsets
        private const val DNS_HEADER_SIZE = 12

        // DNS flags
        private const val FLAG_QR: Int = 0x8000       // Response flag
        private const val FLAG_RA: Int = 0x0080       // Recursion available
        private const val RCODE_NXDOMAIN: Int = 0x0003
    }

    /** Result of processing a DNS query. */
    data class DnsResult(
        /** DNS response payload (without IP/UDP headers). */
        val responsePayload: ByteArray,
        /** Was this query blocked? */
        val blocked: Boolean,
        /** Queried domain name. */
        val queryDomain: String,
        /** Resolved IPs (empty if blocked). */
        val resolvedIps: List<String> = emptyList()
    )

    /**
     * Process a DNS query payload.
     *
     * @param queryPayload  Raw DNS query (after UDP header)
     * @param length        Length of DNS payload
     * @param protectedSocketFactory  Creates a protected DatagramSocket
     * @return [DnsResult] with response payload, or null on parse failure
     */
    fun processQuery(
        queryPayload: ByteArray,
        offset: Int,
        length: Int,
        protectedSocketFactory: () -> DatagramSocket
    ): DnsResult? {
        if (length < DNS_HEADER_SIZE) return null

        // Extract domain name from query
        val domain = extractQueryDomain(queryPayload, offset, length) ?: return null

        // Check blocklist
        if (isDomainBlocked(domain)) {
            Log.d(TAG, "Blocked DNS query for: $domain")
            val nxResponse = craftNxdomainResponse(queryPayload, offset, length)
            return DnsResult(
                responsePayload = nxResponse,
                blocked = true,
                queryDomain = domain
            )
        }

        // Forward to upstream
        val response = forwardToUpstream(
            queryPayload, offset, length, protectedSocketFactory
        )
        if (response == null) {
            Log.w(TAG, "Upstream DNS failed for: $domain")
            return null
        }

        // Extract resolved IPs from response (for IOC cross-reference)
        val resolvedIps = extractAnswerIps(response, 0, response.size)

        return DnsResult(
            responsePayload = response,
            blocked = false,
            queryDomain = domain,
            resolvedIps = resolvedIps
        )
    }

    // ── Domain extraction ───────────────────────────────────────

    /**
     * Parse QNAME from the DNS query section.
     * Format: [len][label][len][label]...[0]
     */
    fun extractQueryDomain(buf: ByteArray, offset: Int, length: Int): String? {
        if (length < DNS_HEADER_SIZE + 2) return null

        val parts = mutableListOf<String>()
        var pos = offset + DNS_HEADER_SIZE

        while (pos < offset + length) {
            val labelLen = buf[pos].toInt() and 0xFF
            if (labelLen == 0) break
            if (labelLen > 63) return null  // compression pointer — unexpected in query
            pos++
            if (pos + labelLen > offset + length) return null
            parts.add(String(buf, pos, labelLen, Charsets.US_ASCII))
            pos += labelLen
        }

        return if (parts.isNotEmpty()) parts.joinToString(".").lowercase() else null
    }

    // ── Blocklist check ─────────────────────────────────────────

    private fun isDomainBlocked(domain: String): Boolean {
        val blocked = blockedDomains()
        val lower = domain.lowercase()
        // Exact match
        if (lower in blocked) return true
        // Subdomain match: if "evil.example.com" is queried and
        // "example.com" is in the blocklist, block it
        val parts = lower.split(".")
        for (i in 1 until parts.size) {
            val parent = parts.subList(i, parts.size).joinToString(".")
            if (parent in blocked) return true
        }
        return false
    }

    // ── NXDOMAIN response ───────────────────────────────────────

    /**
     * Craft an NXDOMAIN response by flipping flags in a copy of the query.
     * This is fast and avoids building a response from scratch.
     */
    private fun craftNxdomainResponse(
        query: ByteArray, offset: Int, length: Int
    ): ByteArray {
        val response = ByteArray(length)
        System.arraycopy(query, offset, response, 0, length)

        // Set QR=1 (response), keep opcode, set RA=1, RCODE=NXDOMAIN
        val origFlags = ((response[2].toInt() and 0xFF) shl 8) or
            (response[3].toInt() and 0xFF)
        val newFlags = (origFlags or FLAG_QR or FLAG_RA) and 0xFFF0 or RCODE_NXDOMAIN
        response[2] = ((newFlags shr 8) and 0xFF).toByte()
        response[3] = (newFlags and 0xFF).toByte()

        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        response[6] = 0; response[7] = 0   // ANCOUNT
        response[8] = 0; response[9] = 0   // NSCOUNT
        response[10] = 0; response[11] = 0 // ARCOUNT

        return response
    }

    // ── Upstream forwarding ─────────────────────────────────────

    private fun forwardToUpstream(
        query: ByteArray, offset: Int, length: Int,
        socketFactory: () -> DatagramSocket
    ): ByteArray? {
        val queryBytes = if (offset == 0 && length == query.size) query
        else ByteArray(length).also { System.arraycopy(query, offset, it, 0, length) }

        fun queryUpstream(host: String): ByteArray? = try {
            socketFactory().use { socket ->
                socket.soTimeout = DNS_TIMEOUT_MS
                val addr = InetAddress.getByName(host)
                socket.send(DatagramPacket(queryBytes, queryBytes.size, addr, DNS_PORT))
                val responseBuf = ByteArray(MAX_DNS_PACKET)
                val responsePacket = DatagramPacket(responseBuf, responseBuf.size)
                socket.receive(responsePacket)
                responseBuf.copyOf(responsePacket.length)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Upstream DNS $host failed: ${e.message}")
            null
        }

        return queryUpstream(upstreamDns) ?: queryUpstream(upstreamDnsAlt).also { result ->
            if (result == null) Log.e(TAG, "Both upstream DNS servers failed")
        }
    }

    // ── Answer IP extraction ────────────────────────────────────

    /**
     * Extract A record IPs from a DNS response for IOC cross-referencing.
     * Minimal parser — handles simple responses.
     */
    private fun extractAnswerIps(buf: ByteArray, offset: Int, length: Int): List<String> {
        if (length < DNS_HEADER_SIZE) return emptyList()
        val qdCount = ((buf[offset + 4].toInt() and 0xFF) shl 8) or
            (buf[offset + 5].toInt() and 0xFF)
        val anCount = ((buf[offset + 6].toInt() and 0xFF) shl 8) or
            (buf[offset + 7].toInt() and 0xFF)
        if (anCount == 0) return emptyList()

        // Skip question section
        var pos = offset + DNS_HEADER_SIZE
        for (i in 0 until qdCount) {
            pos = skipDnsName(buf, pos, offset + length) ?: return emptyList()
            pos += 4 // QTYPE + QCLASS
        }

        // Parse answers
        val ips = mutableListOf<String>()
        for (i in 0 until anCount) {
            if (pos >= offset + length) break
            pos = skipDnsName(buf, pos, offset + length) ?: break
            if (pos + 10 > offset + length) break
            val aType = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val rdLength = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            pos += 10
            if (aType == 1 && rdLength == 4 && pos + 4 <= offset + length) {
                ips.add(
                    "${buf[pos].toInt() and 0xFF}.${buf[pos + 1].toInt() and 0xFF}." +
                        "${buf[pos + 2].toInt() and 0xFF}.${buf[pos + 3].toInt() and 0xFF}"
                )
            }
            pos += rdLength
        }
        return ips
    }

    /** Skip a DNS name (handles compression pointers). */
    private fun skipDnsName(buf: ByteArray, start: Int, limit: Int): Int? {
        var pos = start
        while (pos < limit) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return pos + 2  // compression pointer
            pos += 1 + len
        }
        return null
    }
}
