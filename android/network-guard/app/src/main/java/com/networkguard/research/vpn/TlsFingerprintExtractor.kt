package com.networkguard.research.vpn

import java.security.MessageDigest

/**
 * Extracts JA3 fingerprints from TLS ClientHello messages.
 *
 * JA3 is a method for creating SSL/TLS client fingerprints by hashing:
 *   TLSVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
 *
 * Reference: https://github.com/salesforce/ja3
 *
 * This allows us to identify spyware implants by their TLS handshake
 * characteristics, even when they use legitimate-looking certificates
 * or rotate domains/IPs. Pegasus and similar implants have known
 * JA3 hashes that differ from standard browser/app fingerprints.
 *
 * GREASE (RFC 8701) values are filtered out per the JA3 spec.
 */
object TlsFingerprintExtractor {

    /** Result of JA3 extraction. */
    data class Ja3Result(
        val ja3String: String,
        val ja3Hash: String,
        val tlsVersion: Int,
        val sniHostname: String?,
        val cipherCount: Int,
        val extensionCount: Int
    )

    // TLS record types
    private const val TLS_HANDSHAKE: Byte = 0x16
    private const val HANDSHAKE_CLIENT_HELLO: Byte = 0x01

    // Extension types we need
    private const val EXT_SNI: Int = 0x0000
    private const val EXT_ELLIPTIC_CURVES: Int = 0x000A   // supported_groups
    private const val EXT_EC_POINT_FORMATS: Int = 0x000B

    // GREASE values (must be filtered from JA3)
    private val GREASE_VALUES = setOf(
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a,
        0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a,
        0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
    )

    /**
     * Attempt to extract JA3 from a packet payload.
     *
     * @param buf    Full packet buffer
     * @param offset Start of TCP/UDP payload (after transport header)
     * @param length Payload length
     * @return [Ja3Result] or null if not a TLS ClientHello
     */
    fun extractJa3(buf: ByteArray, offset: Int, length: Int): Ja3Result? {
        if (length < 6) return null

        // Check TLS record header
        if (buf[offset] != TLS_HANDSHAKE) return null
        // Skip record version (2 bytes) + record length (2 bytes)
        val recordLen = readUint16(buf, offset + 3)
        if (length < 5 + recordLen) return null

        // Handshake header
        val hsOffset = offset + 5
        if (buf[hsOffset] != HANDSHAKE_CLIENT_HELLO) return null

        // Handshake length (3 bytes) — skip
        val hsLen = readUint24(buf, hsOffset + 1)
        if (length < 9 + hsLen) return null

        var pos = hsOffset + 4  // after handshake type + length

        // Client version (2 bytes) — this is the JA3 TLS version
        val tlsVersion = readUint16(buf, pos)
        pos += 2

        // Random (32 bytes)
        pos += 32

        // Session ID
        if (pos >= offset + length) return null
        val sessionIdLen = buf[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen

        // Cipher suites
        if (pos + 2 > offset + length) return null
        val cipherSuitesLen = readUint16(buf, pos)
        pos += 2
        val cipherSuites = mutableListOf<Int>()
        val cipherEnd = pos + cipherSuitesLen
        while (pos + 1 < cipherEnd && pos + 1 < offset + length) {
            val cs = readUint16(buf, pos)
            if (!isGrease(cs)) cipherSuites.add(cs)
            pos += 2
        }
        pos = cipherEnd

        // Compression methods — skip
        if (pos >= offset + length) return null
        val compMethodsLen = buf[pos].toInt() and 0xFF
        pos += 1 + compMethodsLen

        // Extensions
        val extensions = mutableListOf<Int>()
        val ellipticCurves = mutableListOf<Int>()
        val ecPointFormats = mutableListOf<Int>()
        var sniHostname: String? = null

        if (pos + 2 <= offset + length) {
            val extensionsLen = readUint16(buf, pos)
            pos += 2
            val extEnd = pos + extensionsLen

            while (pos + 4 <= extEnd && pos + 4 <= offset + length) {
                val extType = readUint16(buf, pos)
                val extLen = readUint16(buf, pos + 2)
                val extDataStart = pos + 4

                if (!isGrease(extType)) extensions.add(extType)

                // Parse specific extensions
                when (extType) {
                    EXT_SNI -> {
                        sniHostname = parseSni(buf, extDataStart, extLen, offset + length)
                    }
                    EXT_ELLIPTIC_CURVES -> {
                        parseEllipticCurves(
                            buf, extDataStart, extLen, offset + length, ellipticCurves
                        )
                    }
                    EXT_EC_POINT_FORMATS -> {
                        parseEcPointFormats(
                            buf, extDataStart, extLen, offset + length, ecPointFormats
                        )
                    }
                }

                pos = extDataStart + extLen
            }
        }

        // Build JA3 string
        val ja3String = buildJa3String(
            tlsVersion, cipherSuites, extensions, ellipticCurves, ecPointFormats
        )
        val ja3Hash = md5Hex(ja3String)

        return Ja3Result(
            ja3String = ja3String,
            ja3Hash = ja3Hash,
            tlsVersion = tlsVersion,
            sniHostname = sniHostname,
            cipherCount = cipherSuites.size,
            extensionCount = extensions.size
        )
    }

    // ── JA3 string construction ─────────────────────────────────

    private fun buildJa3String(
        version: Int,
        ciphers: List<Int>,
        extensions: List<Int>,
        curves: List<Int>,
        pointFormats: List<Int>
    ): String {
        return listOf(
            version.toString(),
            ciphers.joinToString("-"),
            extensions.joinToString("-"),
            curves.joinToString("-"),
            pointFormats.joinToString("-")
        ).joinToString(",")
    }

    // ── Extension parsers ───────────────────────────────────────

    private fun parseSni(
        buf: ByteArray, start: Int, len: Int, limit: Int
    ): String? {
        if (start + 5 > limit || start + 5 > start + len) return null
        // SNI list length (2) + type (1) + name length (2)
        val nameLen = readUint16(buf, start + 3)
        val nameStart = start + 5
        if (nameStart + nameLen > limit) return null
        return try {
            String(buf, nameStart, nameLen, Charsets.US_ASCII)
        } catch (_: Exception) {
            null
        }
    }

    private fun parseEllipticCurves(
        buf: ByteArray, start: Int, len: Int, limit: Int,
        out: MutableList<Int>
    ) {
        if (start + 2 > limit || len < 2) return
        val listLen = readUint16(buf, start)
        var pos = start + 2
        val end = (start + 2 + listLen).coerceAtMost(limit).coerceAtMost(start + len)
        while (pos + 1 < end) {
            val curve = readUint16(buf, pos)
            if (!isGrease(curve)) out.add(curve)
            pos += 2
        }
    }

    private fun parseEcPointFormats(
        buf: ByteArray, start: Int, len: Int, limit: Int,
        out: MutableList<Int>
    ) {
        if (start + 1 > limit || len < 1) return
        val listLen = buf[start].toInt() and 0xFF
        var pos = start + 1
        val end = (start + 1 + listLen).coerceAtMost(limit).coerceAtMost(start + len)
        while (pos < end) {
            val fmt = buf[pos].toInt() and 0xFF
            if (!isGrease(fmt)) out.add(fmt)
            pos++
        }
    }

    // ── Utilities ───────────────────────────────────────────────

    private fun readUint16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    private fun readUint24(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 16) or
            ((buf[off + 1].toInt() and 0xFF) shl 8) or
            (buf[off + 2].toInt() and 0xFF)

    private fun isGrease(value: Int): Boolean = value in GREASE_VALUES

    private fun md5Hex(input: String): String {
        val md = MessageDigest.getInstance("MD5")
        val digest = md.digest(input.toByteArray(Charsets.US_ASCII))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
