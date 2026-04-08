package com.networkguard.research.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.networkguard.research.NetworkGuardApp
import com.networkguard.research.R
import com.networkguard.research.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket

/**
 * Full-tunnel local VPN with integrated detection capabilities.
 *
 * ── Architecture ─────────────────────────────────────────────────
 *
 *   TUN fd (read)                         TUN fd (write)
 *       │                                      ▲
 *       ▼                                      │
 *   ┌──────────────────────────────────────────────────┐
 *   │              Packet Processing Loop               │
 *   │                                                    │
 *   │  1. Parse IP/TCP/UDP headers (PacketParser)        │
 *   │  2. Check blocked IP set → DROP + TCP RST          │
 *   │  3. DNS (UDP 53) → DnsInterceptor                  │
 *   │  4. TLS ClientHello → JA3 extraction               │
 *   │  5. Emit signals to NetworkMonitor                  │
 *   │  6. Allowed traffic → SessionRelay                  │
 *   └──────────────────────────────────────────────────┘
 *
 * ── Modes ────────────────────────────────────────────────────────
 *
 *   SIMPLE   — sinkhole blocked IPs + DNS intercept only.
 *              Allowed traffic bypasses TUN entirely.
 *              Lower CPU/battery; no JA3 on allowed traffic.
 *
 *   FULL     — route 0.0.0.0/0 through TUN.
 *              JA3 on ALL outbound TLS. Full visibility.
 *              Higher CPU; requires session relay for forwarding.
 *
 * Default: SIMPLE mode. FULL mode requires SessionRelay (chunk 9d).
 */
class GuardVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.networkguard.research.vpn.START"
        const val ACTION_STOP = "com.networkguard.research.vpn.STOP"
        const val EXTRA_FULL_TUNNEL = "full_tunnel"

        private const val TAG = "GuardVpn"
        private const val NOTIFICATION_ID = 1
        private const val CHANNEL_ID = "vpn_status"

        // TUN interface addresses
        private const val TUN_ADDRESS = "10.120.0.1"
        private const val TUN_DNS = "10.120.0.2"  // fake DNS addr in full mode
        private const val TUN_NETMASK = 30

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _mode = MutableStateFlow(TunnelMode.SIMPLE)
        val mode: StateFlow<TunnelMode> = _mode.asStateFlow()
    }

    enum class TunnelMode { SIMPLE, FULL }

    private var vpnFd: ParcelFileDescriptor? = null
    private var serviceScope: CoroutineScope? = null
    @Volatile
    private var running = false

    private lateinit var dnsInterceptor: DnsInterceptor

    // Blocked IP set as raw int for fast comparison in hot loop
    private var blockedIpInts = emptySet<Int>()
    // String set for NetworkMonitor
    private var blockedIpStrings = emptySet<String>()
    private var blockedDomains = emptySet<String>()

    private var tunnelMode = TunnelMode.SIMPLE

    // ── Lifecycle ───────────────────────────────────────────────

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
                Service.START_NOT_STICKY
            }
            else -> {
                tunnelMode = if (intent?.getBooleanExtra(EXTRA_FULL_TUNNEL, false) == true) {
                    TunnelMode.FULL
                } else {
                    TunnelMode.SIMPLE
                }
                startTunnel()
                Service.START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    // ── Tunnel setup ────────────────────────────────────────────

    private fun startTunnel() {
        if (vpnFd != null) return

        val app = application as NetworkGuardApp
        val repo = app.blocklistRepository

        blockedIpStrings = repo.blockedIps.value + app.responseEngine.runtimeBlockedIps.value
        blockedIpInts = blockedIpStrings.mapNotNull { ipStringToInt(it) }.toSet()
        blockedDomains = repo.blockedDomains.value + app.responseEngine.runtimeBlockedDomains.value

        // Setup DNS interceptor
        dnsInterceptor = DnsInterceptor(
            blockedDomains = { blockedDomains },
            upstreamDns = "8.8.8.8",
            upstreamDnsAlt = "1.1.1.1"
        )

        // Update NetworkMonitor blocklists
        app.networkMonitor.updateBlocklists(blockedIpStrings, blockedDomains)

        val builder = Builder()
            .setSession("GraphBurn")
            .addAddress(TUN_ADDRESS, TUN_NETMASK)
            .setMtu(1500)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setBlocking(true)
        }

        builder.setConfigureIntent(
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE
            )
        )

        when (tunnelMode) {
            TunnelMode.SIMPLE -> configureSimpleMode(builder)
            TunnelMode.FULL -> configureFullMode(builder)
        }

        vpnFd = builder.establish()
        if (vpnFd == null) {
            Log.e(TAG, "establish() returned null")
            stopSelf()
            return
        }

        running = true
        _isRunning.value = true
        _mode.value = tunnelMode

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        serviceScope = scope

        // Start packet loop (detection orchestrator already running from Application)
        scope.launch { packetLoop() }

        val ruleCount = blockedIpStrings.size
        val notification = buildNotification(ruleCount)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        Log.i(TAG, "VPN active — mode=$tunnelMode, blocking $ruleCount IPs")
    }

    private fun configureSimpleMode(builder: Builder) {
        // Route only blocked IPs through TUN
        for (ip in blockedIpStrings) {
            try {
                val prefix = if (ip.contains(':')) 128 else 32
                builder.addRoute(ip, prefix)
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "Skipping bad route: $ip", e)
            }
        }
        // Route DNS through TUN for domain-level blocking
        builder.addDnsServer(TUN_DNS)
        builder.addRoute(TUN_DNS, 32)
    }

    private fun configureFullMode(builder: Builder) {
        // Route ALL IPv4 traffic through TUN
        builder.addRoute("0.0.0.0", 0)
        builder.addDnsServer(TUN_DNS)
    }

    private fun stopTunnel() {
        running = false
        _isRunning.value = false
        _mode.value = TunnelMode.SIMPLE

        try {
            vpnFd?.close()
        } catch (_: Exception) {
        }
        vpnFd = null

        serviceScope?.cancel()
        serviceScope = null

        Log.i(TAG, "VPN stopped")
    }

    // ── Packet processing loop ──────────────────────────────────

    private fun packetLoop() {
        val fd = vpnFd?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)

        val buf = ByteArray(1500)
        val app = application as NetworkGuardApp
        val monitor = app.networkMonitor

        // Track seen TCP connections to avoid duplicate signals per flow
        val seenFlows = LruStringSet(4096)

        while (running) {
            val length: Int
            try {
                length = input.read(buf)
                if (length < 0) break
            } catch (_: Exception) {
                break
            }

            if (length < 20) continue
            if (!PacketParser.isIpv4(buf, length)) continue

            val ipHdrLen = PacketParser.ipHeaderLen(buf)
            val proto = PacketParser.protocol(buf)
            if (proto != PacketParser.PROTO_TCP && proto != PacketParser.PROTO_UDP) {
                // Drop non-TCP/UDP (ICMP etc.) in this version
                continue
            }
            if (length < ipHdrLen + 8) continue

            val destIpInt = PacketParser.destIpRaw(buf)
            val destIp = PacketParser.destIp(buf)
            val srcIp = PacketParser.srcIp(buf)
            val destPort = PacketParser.destPort(buf, ipHdrLen)
            val srcPort = PacketParser.srcPort(buf, ipHdrLen)

            // ── 1. Blocked IP check ─────────────────────────
            if (destIpInt in blockedIpInts) {
                handleBlockedPacket(buf, length, ipHdrLen, proto, output)
                monitor.onNewConnection(destIp, destPort, proto, length)
                continue
            }

            // ── 2. DNS interception (UDP port 53) ───────────
            if (proto == PacketParser.PROTO_UDP && destPort == 53) {
                handleDnsPacket(buf, length, ipHdrLen, srcIp, srcPort, output, monitor)
                continue
            }

            // ── 3. TCP inspection ───────────────────────────
            if (proto == PacketParser.PROTO_TCP) {
                val flags = PacketParser.tcpFlags(buf, ipHdrLen)
                val isSyn = (flags and PacketParser.TCP_SYN) != 0 &&
                    (flags and PacketParser.TCP_ACK) == 0
                val flowKey = "$srcIp:$srcPort→$destIp:$destPort"

                // New connection signal (SYN only, deduplicated)
                if (isSyn && seenFlows.add(flowKey)) {
                    monitor.onNewConnection(destIp, destPort, proto, length)
                }

                // JA3 extraction: first data packet on port 443
                if (destPort == 443 || destPort == 8443) {
                    val payloadOff = PacketParser.payloadOffset(buf, ipHdrLen, proto)
                    val payloadLen = PacketParser.payloadLength(buf, length, ipHdrLen, proto)
                    if (payloadLen > 5 && buf[payloadOff] == 0x16.toByte()) {
                        // TLS handshake record
                        val ja3 = TlsFingerprintExtractor.extractJa3(
                            buf, payloadOff, payloadLen
                        )
                        if (ja3 != null) {
                            monitor.onTlsClientHello(destIp, destPort, ja3)
                        }
                    }
                }
            }

            // ── 4. UDP inspection (non-DNS) ─────────────────
            if (proto == PacketParser.PROTO_UDP && destPort != 53) {
                val flowKey = "$srcIp:$srcPort→$destIp:$destPort/udp"
                if (seenFlows.add(flowKey)) {
                    monitor.onNewConnection(destIp, destPort, proto, length)
                }
            }

            // ── 5. Forward allowed traffic ──────────────────
            when (tunnelMode) {
                TunnelMode.SIMPLE -> {
                    // In simple mode, only blocked IPs + DNS are routed here.
                    // If we reach here, it's unblocked DNS or unexpected.
                    // Drop silently (shouldn't normally happen).
                }
                TunnelMode.FULL -> {
                    // Full tunnel: forward via session relay
                    // TODO: SessionRelay (chunk 9d) handles TCP/UDP forwarding
                    // For now, in full mode we inspect but cannot forward
                    // without the relay layer. Document this limitation.
                    forwardPacketSimple(buf, length, destIp, destPort, proto)
                }
            }
        }

        Log.d(TAG, "Packet loop exited")
    }

    // ── Blocked packet handling ─────────────────────────────────

    /**
     * For blocked IPs:
     *   TCP → craft and send RST back through TUN (instant connection failure)
     *   UDP → silently drop
     */
    private fun handleBlockedPacket(
        buf: ByteArray,
        @Suppress("UNUSED_PARAMETER") length: Int,
        ipHdrLen: Int,
        proto: Int,
        output: FileOutputStream
    ) {
        if (proto == PacketParser.PROTO_TCP) {
            val flags = PacketParser.tcpFlags(buf, ipHdrLen)
            // Only RST SYN packets (don't RST an RST)
            if ((flags and PacketParser.TCP_RST) != 0) return
            if ((flags and PacketParser.TCP_SYN) == 0) return

            try {
                val rst = craftTcpRst(buf, ipHdrLen)
                if (rst != null) {
                    output.write(rst)
                    output.flush()
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to write RST", e)
            }
        }
        // UDP: silently dropped
    }

    /**
     * Craft a TCP RST packet in response to an incoming SYN.
     * Swaps src/dst, sets RST+ACK, acks the SYN.
     */
    private fun craftTcpRst(originalBuf: ByteArray, ipHdrLen: Int): ByteArray? {
        // Minimum RST: 20-byte IP header + 20-byte TCP header
        val rstLen = 40
        val rst = ByteArray(rstLen)

        // ── IP header ───────────────────────────────────────
        rst[0] = 0x45.toByte()                           // version=4, IHL=5
        rst[1] = 0                                        // DSCP/ECN
        rst[2] = ((rstLen shr 8) and 0xFF).toByte()       // total length
        rst[3] = (rstLen and 0xFF).toByte()
        rst[4] = 0; rst[5] = 0                            // identification
        rst[6] = 0x40.toByte(); rst[7] = 0               // flags=DF, frag=0
        rst[8] = 64                                       // TTL
        rst[9] = PacketParser.PROTO_TCP.toByte()          // protocol
        rst[10] = 0; rst[11] = 0                          // checksum (computed below)

        // Swap src ↔ dst IP
        System.arraycopy(originalBuf, 16, rst, 12, 4)    // orig dst → rst src
        System.arraycopy(originalBuf, 12, rst, 16, 4)    // orig src → rst dst

        // IP checksum
        val ipCsum = ChecksumUtil.internetChecksum(rst, 0, 20)
        rst[10] = ((ipCsum shr 8) and 0xFF).toByte()
        rst[11] = (ipCsum and 0xFF).toByte()

        // ── TCP header ──────────────────────────────────────
        val tcpOff = 20

        // Swap src ↔ dst port
        rst[tcpOff] = originalBuf[ipHdrLen + 2]          // orig dstPort → rst srcPort
        rst[tcpOff + 1] = originalBuf[ipHdrLen + 3]
        rst[tcpOff + 2] = originalBuf[ipHdrLen]          // orig srcPort → rst dstPort
        rst[tcpOff + 3] = originalBuf[ipHdrLen + 1]

        // Seq = 0
        rst[tcpOff + 4] = 0; rst[tcpOff + 5] = 0
        rst[tcpOff + 6] = 0; rst[tcpOff + 7] = 0

        // Ack = original seq + 1
        val origSeq = PacketParser.tcpSeqNum(originalBuf, ipHdrLen)
        val ackNum = origSeq + 1
        rst[tcpOff + 8] = ((ackNum shr 24) and 0xFF).toByte()
        rst[tcpOff + 9] = ((ackNum shr 16) and 0xFF).toByte()
        rst[tcpOff + 10] = ((ackNum shr 8) and 0xFF).toByte()
        rst[tcpOff + 11] = (ackNum and 0xFF).toByte()

        // Data offset = 5 (20 bytes), flags = RST+ACK
        rst[tcpOff + 12] = 0x50.toByte()                 // data offset = 5
        rst[tcpOff + 13] = (PacketParser.TCP_RST or PacketParser.TCP_ACK).toByte()

        // Window = 0
        rst[tcpOff + 14] = 0; rst[tcpOff + 15] = 0

        // Checksum placeholder
        rst[tcpOff + 16] = 0; rst[tcpOff + 17] = 0
        // Urgent pointer = 0
        rst[tcpOff + 18] = 0; rst[tcpOff + 19] = 0

        // TCP checksum with pseudo-header
        val srcIpBytes = ByteArray(4)
        System.arraycopy(rst, 12, srcIpBytes, 0, 4)
        val dstIpBytes = ByteArray(4)
        System.arraycopy(rst, 16, dstIpBytes, 0, 4)
        val tcpCsum = ChecksumUtil.tcpChecksum(srcIpBytes, dstIpBytes, rst, tcpOff, 20)
        rst[tcpOff + 16] = ((tcpCsum shr 8) and 0xFF).toByte()
        rst[tcpOff + 17] = (tcpCsum and 0xFF).toByte()

        return rst
    }

    // ── DNS handling ────────────────────────────────────────────

    private fun handleDnsPacket(
        buf: ByteArray,
        length: Int,
        ipHdrLen: Int,
        srcIp: String,
        srcPort: Int,
        output: FileOutputStream,
        monitor: com.networkguard.research.monitor.NetworkMonitor
    ) {
        val udpPayloadOff = ipHdrLen + 8
        val udpPayloadLen = length - udpPayloadOff
        if (udpPayloadLen < 12) return

        val result = dnsInterceptor.processQuery(
            queryPayload = buf,
            offset = udpPayloadOff,
            length = udpPayloadLen,
            protectedSocketFactory = {
                DatagramSocket().also { protect(it) }
            }
        ) ?: return

        // Emit to network monitor
        monitor.onDnsResolution(result.queryDomain, result.resolvedIps, result.blocked)

        // Cross-reference resolved IPs against blocklist
        if (!result.blocked) {
            for (resolvedIp in result.resolvedIps) {
                val resolvedInt = ipStringToInt(resolvedIp)
                if (resolvedInt != null && resolvedInt in blockedIpInts) {
                    // Add to runtime block set
                    blockedIpInts = blockedIpInts + resolvedInt
                    blockedIpStrings = blockedIpStrings + resolvedIp
                    Log.i(TAG, "Dynamic block: $resolvedIp (resolved from ${result.queryDomain})")
                }
            }
        }

        // Wrap DNS response in IP/UDP and write back to TUN
        val dnsResponse = result.responsePayload
        writeDnsResponse(dnsResponse, srcIp, srcPort, output)
    }

    /**
     * Constructs an IP/UDP packet containing the DNS response
     * and writes it to the TUN fd so the OS delivers it to the
     * requesting application.
     */
    private fun writeDnsResponse(
        dnsPayload: ByteArray,
        origSrcIp: String,
        origSrcPort: Int,
        output: FileOutputStream
    ) {
        val udpLen = 8 + dnsPayload.size
        val totalLen = 20 + udpLen
        val packet = ByteArray(totalLen)

        // IP header: src = TUN_DNS, dst = origSrcIp
        packet[0] = 0x45.toByte()
        packet[2] = ((totalLen shr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[6] = 0x40.toByte()  // DF
        packet[8] = 64             // TTL
        packet[9] = PacketParser.PROTO_UDP.toByte()

        val srcBytes = ChecksumUtil.ipToBytes(TUN_DNS)
        val dstBytes = ChecksumUtil.ipToBytes(origSrcIp)
        System.arraycopy(srcBytes, 0, packet, 12, 4)
        System.arraycopy(dstBytes, 0, packet, 16, 4)

        // IP checksum
        val ipCsum = ChecksumUtil.internetChecksum(packet, 0, 20)
        packet[10] = ((ipCsum shr 8) and 0xFF).toByte()
        packet[11] = (ipCsum and 0xFF).toByte()

        // UDP header
        val udpOff = 20
        packet[udpOff] = 0; packet[udpOff + 1] = 53          // src port = 53
        packet[udpOff + 2] = ((origSrcPort shr 8) and 0xFF).toByte()
        packet[udpOff + 3] = (origSrcPort and 0xFF).toByte()
        packet[udpOff + 4] = ((udpLen shr 8) and 0xFF).toByte()
        packet[udpOff + 5] = (udpLen and 0xFF).toByte()
        // UDP checksum = 0 (optional for IPv4)
        packet[udpOff + 6] = 0; packet[udpOff + 7] = 0

        // DNS payload
        System.arraycopy(dnsPayload, 0, packet, udpOff + 8, dnsPayload.size)

        try {
            output.write(packet)
            output.flush()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to write DNS response", e)
        }
    }

    // ── Simple packet forwarding (full-tunnel placeholder) ──────

    /**
     * Minimal UDP forwarding for full-tunnel mode.
     * TCP forwarding requires SessionRelay (chunk 9d).
     *
     * This is a simplified approach — real production use
     * needs proper session-based relay with NIO.
     */
    @Suppress("UNUSED_PARAMETER")
    private fun forwardPacketSimple(
        buf: ByteArray,
        length: Int,
        destIp: String,
        destPort: Int,
        proto: Int
    ) {
        // In simple mode this is never called.
        // In full mode, TCP forwarding is handled by SessionRelay.
        // For now: allowed traffic in full mode will be dropped
        // until SessionRelay is integrated.
        //
        // TODO: Integrate SessionRelay for full-tunnel forwarding.
        // This is documented as a known limitation of the current build.
    }

    // ── Utilities ───────────────────────────────────────────────

    private fun ipStringToInt(ip: String): Int? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        return try {
            ((parts[0].toInt() and 0xFF) shl 24) or
                ((parts[1].toInt() and 0xFF) shl 16) or
                ((parts[2].toInt() and 0xFF) shl 8) or
                (parts[3].toInt() and 0xFF)
        } catch (_: NumberFormatException) {
            null
        }
    }

    // ── LRU set for flow dedup ──────────────────────────────────

    private class LruStringSet(private val maxSize: Int) {
        private val map = LinkedHashMap<String, Boolean>(
            maxSize,
            0.75f,
            true
        )

        fun add(key: String): Boolean {
            if (map.containsKey(key)) return false
            map[key] = true
            while (map.size > maxSize) {
                map.remove(map.entries.first().key)
            }
            return true
        }
    }

    // ── Notification ────────────────────────────────────────────

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) != null) return
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW
            )
        )
    }

    private fun buildNotification(ruleCount: Int): Notification {
        val modeLabel = if (tunnelMode == TunnelMode.FULL) "Full" else "Simple"
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText("$modeLabel mode — $ruleCount IPs blocked")
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }
}
