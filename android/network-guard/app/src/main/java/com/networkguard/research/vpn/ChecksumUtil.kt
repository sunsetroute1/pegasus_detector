package com.networkguard.research.vpn

/**
 * IP / TCP / UDP checksum computation.
 * Needed when we construct response packets (RST, DNS NXDOMAIN).
 */
object ChecksumUtil {

    /**
     * Standard RFC 1071 internet checksum.
     * Operates on a byte array region.
     */
    fun internetChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        var remaining = length

        // Sum 16-bit words
        while (remaining > 1) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
            remaining -= 2
        }
        // Odd byte
        if (remaining == 1) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        // Fold 32-bit sum to 16 bits
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.toInt().inv()) and 0xFFFF
    }

    /**
     * Compute TCP checksum including pseudo-header.
     *
     * @param srcIpBytes  4-byte source IP
     * @param dstIpBytes  4-byte destination IP
     * @param tcpSegment  Buffer containing TCP header + data
     * @param offset      Start of TCP header in buffer
     * @param tcpLength   Total TCP segment length (header + data)
     */
    fun tcpChecksum(
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        tcpSegment: ByteArray,
        offset: Int,
        tcpLength: Int
    ): Int {
        // Build pseudo-header + TCP segment
        val pseudo = ByteArray(12 + tcpLength)
        System.arraycopy(srcIpBytes, 0, pseudo, 0, 4)
        System.arraycopy(dstIpBytes, 0, pseudo, 4, 4)
        pseudo[8] = 0                               // reserved
        pseudo[9] = PacketParser.PROTO_TCP.toByte()  // protocol
        pseudo[10] = ((tcpLength shr 8) and 0xFF).toByte()
        pseudo[11] = (tcpLength and 0xFF).toByte()
        System.arraycopy(tcpSegment, offset, pseudo, 12, tcpLength)

        // Zero the checksum field in the copy
        pseudo[12 + 16] = 0
        pseudo[12 + 17] = 0

        return internetChecksum(pseudo, 0, pseudo.size)
    }

    /** Convert dotted-quad IP string to 4-byte array. */
    fun ipToBytes(ip: String): ByteArray {
        val parts = ip.split(".")
        require(parts.size == 4) { "Expected IPv4 dotted-quad, got: $ip" }
        return ByteArray(4) { idx ->
            parts[idx].toInt().toByte()
        }
    }
}
