package com.networkguard.research.vpn

/**
 * Zero-copy parser for raw IP packets read from the TUN interface.
 *
 * Extracts IP + TCP/UDP headers without allocating per-packet objects
 * for the fast path. Only allocates a [ParsedPacket] when the caller
 * requests it (after deciding the packet is interesting).
 *
 * Supports IPv4 only for now (IPv6 is a future enhancement).
 *
 * Reference RFCs:
 *   - RFC 791  (IPv4)
 *   - RFC 793  (TCP)
 *   - RFC 768  (UDP)
 */
object PacketParser {

    // IP protocol numbers
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    // TCP flags
    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    /**
     * Quick check: is this an IPv4 packet we can parse?
     * Returns false for IPv6, malformed, or too-short packets.
     */
    fun isIpv4(buf: ByteArray, length: Int): Boolean {
        if (length < 20) return false
        val version = (buf[0].toInt() and 0xF0) ushr 4
        return version == 4
    }

    /** Extract IPv4 header length in bytes. */
    fun ipHeaderLen(buf: ByteArray): Int {
        val ihl = buf[0].toInt() and 0x0F
        return ihl * 4
    }

    /** Extract IP protocol field (6=TCP, 17=UDP). */
    fun protocol(buf: ByteArray): Int = buf[9].toInt() and 0xFF

    /** Extract total IP packet length. */
    fun totalLength(buf: ByteArray): Int =
        ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)

    /** Extract source IP as dotted-quad string. */
    fun srcIp(buf: ByteArray): String =
        "${buf[12].toInt() and 0xFF}.${buf[13].toInt() and 0xFF}." +
            "${buf[14].toInt() and 0xFF}.${buf[15].toInt() and 0xFF}"

    /** Extract destination IP as dotted-quad string. */
    fun destIp(buf: ByteArray): String =
        "${buf[16].toInt() and 0xFF}.${buf[17].toInt() and 0xFF}." +
            "${buf[18].toInt() and 0xFF}.${buf[19].toInt() and 0xFF}"

    /** Source IP as raw 4-byte int (for fast comparison). */
    fun srcIpRaw(buf: ByteArray): Int =
        ((buf[12].toInt() and 0xFF) shl 24) or
            ((buf[13].toInt() and 0xFF) shl 16) or
            ((buf[14].toInt() and 0xFF) shl 8) or
            (buf[15].toInt() and 0xFF)

    /** Dest IP as raw 4-byte int. */
    fun destIpRaw(buf: ByteArray): Int =
        ((buf[16].toInt() and 0xFF) shl 24) or
            ((buf[17].toInt() and 0xFF) shl 16) or
            ((buf[18].toInt() and 0xFF) shl 8) or
            (buf[19].toInt() and 0xFF)

    // ── TCP ─────────────────────────────────────────────────────

    /** Source port (TCP or UDP — same offset in transport header). */
    fun srcPort(buf: ByteArray, ipHdrLen: Int): Int =
        ((buf[ipHdrLen].toInt() and 0xFF) shl 8) or
            (buf[ipHdrLen + 1].toInt() and 0xFF)

    /** Destination port. */
    fun destPort(buf: ByteArray, ipHdrLen: Int): Int =
        ((buf[ipHdrLen + 2].toInt() and 0xFF) shl 8) or
            (buf[ipHdrLen + 3].toInt() and 0xFF)

    /** TCP sequence number. */
    fun tcpSeqNum(buf: ByteArray, ipHdrLen: Int): Long {
        val off = ipHdrLen
        return ((buf[off + 4].toLong() and 0xFF) shl 24) or
            ((buf[off + 5].toLong() and 0xFF) shl 16) or
            ((buf[off + 6].toLong() and 0xFF) shl 8) or
            (buf[off + 7].toLong() and 0xFF)
    }

    /** TCP acknowledgment number. */
    fun tcpAckNum(buf: ByteArray, ipHdrLen: Int): Long {
        val off = ipHdrLen
        return ((buf[off + 8].toLong() and 0xFF) shl 24) or
            ((buf[off + 9].toLong() and 0xFF) shl 16) or
            ((buf[off + 10].toLong() and 0xFF) shl 8) or
            (buf[off + 11].toLong() and 0xFF)
    }

    /** TCP flags byte. */
    fun tcpFlags(buf: ByteArray, ipHdrLen: Int): Int =
        buf[ipHdrLen + 13].toInt() and 0x3F

    /** TCP data offset (header length) in bytes. */
    fun tcpHeaderLen(buf: ByteArray, ipHdrLen: Int): Int {
        val dataOffset = (buf[ipHdrLen + 12].toInt() and 0xF0) ushr 4
        return dataOffset * 4
    }

    /** TCP window size. */
    fun tcpWindow(buf: ByteArray, ipHdrLen: Int): Int =
        ((buf[ipHdrLen + 14].toInt() and 0xFF) shl 8) or
            (buf[ipHdrLen + 15].toInt() and 0xFF)

    // ── UDP ─────────────────────────────────────────────────────

    /** UDP payload length (includes 8-byte UDP header). */
    fun udpLength(buf: ByteArray, ipHdrLen: Int): Int =
        ((buf[ipHdrLen + 4].toInt() and 0xFF) shl 8) or
            (buf[ipHdrLen + 5].toInt() and 0xFF)

    // ── Payload access ──────────────────────────────────────────

    /** Offset of transport-layer payload within the packet buffer. */
    fun payloadOffset(buf: ByteArray, ipHdrLen: Int, proto: Int): Int {
        return when (proto) {
            PROTO_TCP -> ipHdrLen + tcpHeaderLen(buf, ipHdrLen)
            PROTO_UDP -> ipHdrLen + 8
            else -> ipHdrLen
        }
    }

    /** Length of transport-layer payload. */
    fun payloadLength(buf: ByteArray, length: Int, ipHdrLen: Int, proto: Int): Int {
        val off = payloadOffset(buf, ipHdrLen, proto)
        return (length - off).coerceAtLeast(0)
    }

    // ── Full parse (allocating — use only when needed) ──────────

    fun parse(buf: ByteArray, length: Int): ParsedPacket? {
        if (!isIpv4(buf, length)) return null
        val ipHdrLen = ipHeaderLen(buf)
        if (length < ipHdrLen) return null

        val proto = protocol(buf)
        if (proto != PROTO_TCP && proto != PROTO_UDP) {
            return ParsedPacket(
                srcIp = srcIp(buf), destIp = destIp(buf),
                protocol = proto, srcPort = 0, destPort = 0,
                tcpFlags = 0, payloadOffset = ipHdrLen,
                payloadLength = (length - ipHdrLen).coerceAtLeast(0),
                totalLength = length
            )
        }

        if (length < ipHdrLen + 8) return null  // need at least port fields

        val pOff = payloadOffset(buf, ipHdrLen, proto)
        val pLen = (length - pOff).coerceAtLeast(0)

        return ParsedPacket(
            srcIp = srcIp(buf),
            destIp = destIp(buf),
            protocol = proto,
            srcPort = srcPort(buf, ipHdrLen),
            destPort = destPort(buf, ipHdrLen),
            tcpFlags = if (proto == PROTO_TCP) tcpFlags(buf, ipHdrLen) else 0,
            payloadOffset = pOff,
            payloadLength = pLen,
            totalLength = length
        )
    }
}

data class ParsedPacket(
    val srcIp: String,
    val destIp: String,
    val protocol: Int,
    val srcPort: Int,
    val destPort: Int,
    val tcpFlags: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val totalLength: Int
) {
    val isTcp get() = protocol == PacketParser.PROTO_TCP
    val isUdp get() = protocol == PacketParser.PROTO_UDP
    val isSyn get() = isTcp && (tcpFlags and PacketParser.TCP_SYN) != 0 &&
        (tcpFlags and PacketParser.TCP_ACK) == 0
    val isSynAck get() = isTcp &&
        (tcpFlags and (PacketParser.TCP_SYN or PacketParser.TCP_ACK)) ==
        (PacketParser.TCP_SYN or PacketParser.TCP_ACK)
    val isFin get() = isTcp && (tcpFlags and PacketParser.TCP_FIN) != 0
    val isRst get() = isTcp && (tcpFlags and PacketParser.TCP_RST) != 0
    val hasPayload get() = payloadLength > 0

    /** Flow key for connection tracking. */
    val flowKey: String get() = "$srcIp:$srcPort→$destIp:$destPort/$protocol"
}
