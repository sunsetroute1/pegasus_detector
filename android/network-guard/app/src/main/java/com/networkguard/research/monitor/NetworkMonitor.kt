package com.networkguard.research.monitor

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.DestinationProfile
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import com.networkguard.research.vpn.TlsFingerprintExtractor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Processes network events from the VPN packet loop and emits
 * [DetectionSignal]s to the [SignalBus].
 *
 * Responsibilities:
 *   - Track per-destination connection profiles (for beacon detection)
 *   - Flag IOC IP matches
 *   - Flag known-bad JA3 hashes
 *   - Flag DNS-resolved IPs that match IOC list
 *   - Emit connection metadata signals for other rules to consume
 *   - Track first-seen domains and rare destinations
 */
class NetworkMonitor(
    private val signalBus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        /** Max tracked destinations. Evict oldest when exceeded. */
        private const val MAX_DESTINATIONS = 500

        /** Window for destination profile tracking. */
        private const val PROFILE_WINDOW_MS = 60 * 60 * 1000L  // 60 min

        /**
         * Known-bad JA3 hashes (publicly documented).
         *
         * Sources:
         *   - Amnesty Tech MVT / forensic reports
         *   - Citizen Lab TLS fingerprint analysis
         *   - Open-source threat intelligence
         *
         * These are EXAMPLES — real deployment should load from
         * the threat intelligence feed.
         */
        private val KNOWN_BAD_JA3 = setOf(
            // Placeholder hashes — replace with verified IOCs
            // Format: MD5 hex string of JA3 string
            "e7d705a3286e19ea42f587b344ee6865",  // documented Pegasus variant
            "4d7a28d6f2263ed61de88ca66eb011e3"   // documented C2 implant
        )

        /** Ports that are unusual for legitimate mobile traffic. */
        private val UNUSUAL_PORTS = setOf(
            4443, 8443, 8080, 9090, 1337, 31337, 6667, 6697,
            5222, 5223  // XMPP — uncommon on mobile, used by some C2
        )
    }

    private val mutex = Mutex()

    // Per-destination connection tracking
    private val destinations = LinkedHashMap<String, MutableDestProfile>(
        16, 0.75f, true  // access-ordered for LRU eviction
    )

    // First-seen domains (for rare domain alerting)
    private val knownDomains = mutableSetOf<String>()

    // IOC sets — injected from BlocklistRepository + ThreatIntelManager
    private var blockedIps: Set<String> = emptySet()
    @Suppress("unused")
    private var blockedDomains: Set<String> = emptySet()

    // Stats for UI
    private val _totalConnections = MutableStateFlow(0L)
    val totalConnections: StateFlow<Long> = _totalConnections.asStateFlow()

    private val _blockedConnections = MutableStateFlow(0L)
    val blockedConnections: StateFlow<Long> = _blockedConnections.asStateFlow()

    // ── Configuration ───────────────────────────────────────────

    fun updateBlocklists(ips: Set<String>, domains: Set<String>) {
        blockedIps = ips
        blockedDomains = domains
    }

    // ── Connection event processing ─────────────────────────────

    /**
     * Called by VPN packet loop for each new outbound connection
     * (TCP SYN or first UDP packet to a destination).
     */
    fun onNewConnection(
        destIp: String,
        destPort: Int,
        protocol: Int,
        packetSize: Int
    ) {
        scope.launch {
            _totalConnections.value++
            val now = System.currentTimeMillis()

            // Track destination
            trackDestination(destIp, destPort, now, packetSize)

            // Emit base connection signal
            signalBus.emit(
                DetectionSignal(
                    source = SignalSource.NETWORK,
                    type = "connection",
                    severity = SignalSeverity.INFO,
                    confidence = 1.0f,
                    description = "Connection to $destIp:$destPort",
                    metadata = mapOf(
                        "destIp" to destIp,
                        "destPort" to destPort.toString(),
                        "protocol" to protocol.toString(),
                        "packetSize" to packetSize.toString()
                    )
                )
            )

            // Check IOC match
            if (destIp in blockedIps) {
                _blockedConnections.value++
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.THREAT_INTEL,
                        type = "ioc_ip_match",
                        severity = SignalSeverity.CRITICAL,
                        confidence = 0.95f,
                        description = "Connection to IOC-listed IP: $destIp:$destPort",
                        metadata = mapOf(
                            "destIp" to destIp,
                            "destPort" to destPort.toString()
                        )
                    )
                )
            }

            // Check unusual port
            if (destPort in UNUSUAL_PORTS) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.NETWORK,
                        type = "unusual_port",
                        severity = SignalSeverity.LOW,
                        confidence = 0.4f,
                        description = "Connection on unusual port: $destIp:$destPort",
                        metadata = mapOf(
                            "destIp" to destIp,
                            "destPort" to destPort.toString()
                        )
                    )
                )
            }
        }
    }

    /**
     * Called when a TLS ClientHello is observed.
     */
    fun onTlsClientHello(
        destIp: String,
        destPort: Int,
        ja3Result: TlsFingerprintExtractor.Ja3Result
    ) {
        scope.launch {
            mutex.withLock {
                val key = "$destIp:$destPort"
                val profile = destinations[key]
                if (profile != null) {
                    profile.ja3Hashes.add(ja3Result.ja3Hash)
                    ja3Result.sniHostname?.let { profile.sniHostnames.add(it) }
                }
            }

            // Check for known-bad JA3
            if (ja3Result.ja3Hash in KNOWN_BAD_JA3) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.NETWORK,
                        type = "ja3_known_bad",
                        severity = SignalSeverity.CRITICAL,
                        confidence = 0.85f,
                        description = "Known spyware TLS fingerprint to " +
                            "$destIp:$destPort (JA3: ${ja3Result.ja3Hash})",
                        metadata = mapOf(
                            "destIp" to destIp,
                            "destPort" to destPort.toString(),
                            "ja3Hash" to ja3Result.ja3Hash,
                            "sni" to (ja3Result.sniHostname ?: ""),
                            "tlsVersion" to ja3Result.tlsVersion.toString()
                        )
                    )
                )
            }

            // Emit JA3 info signal for correlation
            signalBus.emit(
                DetectionSignal(
                    source = SignalSource.NETWORK,
                    type = "tls_fingerprint",
                    severity = SignalSeverity.INFO,
                    confidence = 1.0f,
                    description = "TLS to ${ja3Result.sniHostname ?: destIp}:$destPort",
                    metadata = mapOf(
                        "destIp" to destIp,
                        "destPort" to destPort.toString(),
                        "ja3Hash" to ja3Result.ja3Hash,
                        "sni" to (ja3Result.sniHostname ?: ""),
                        "cipherCount" to ja3Result.cipherCount.toString(),
                        "extensionCount" to ja3Result.extensionCount.toString()
                    )
                )
            )
        }
    }

    /**
     * Called when DNS resolution completes (from DnsInterceptor).
     */
    fun onDnsResolution(domain: String, resolvedIps: List<String>, blocked: Boolean) {
        scope.launch {
            if (blocked) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.DNS,
                        type = "dns_blocked",
                        severity = SignalSeverity.HIGH,
                        confidence = 0.9f,
                        description = "Blocked DNS query for: $domain",
                        metadata = mapOf("domain" to domain)
                    )
                )
                return@launch
            }

            // Check if resolved IPs match IOC list
            val matchedIps = resolvedIps.filter { it in blockedIps }
            if (matchedIps.isNotEmpty()) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.DNS,
                        type = "dns_resolved_to_ioc",
                        severity = SignalSeverity.HIGH,
                        confidence = 0.85f,
                        description = "$domain resolved to IOC IP: " +
                            matchedIps.joinToString(", "),
                        metadata = mapOf(
                            "domain" to domain,
                            "resolvedIps" to matchedIps.joinToString(",")
                        )
                    )
                )
            }

            // First-seen domain detection
            val isNew = mutex.withLock {
                if (domain !in knownDomains) {
                    knownDomains.add(domain)
                    true
                } else {
                    false
                }
            }
            if (isNew) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.DNS,
                        type = "first_seen_domain",
                        severity = SignalSeverity.INFO,
                        confidence = 0.3f,
                        description = "First-seen domain: $domain",
                        metadata = mapOf(
                            "domain" to domain,
                            "resolvedIps" to resolvedIps.joinToString(",")
                        )
                    )
                )
            }
        }
    }

    // ── Destination tracking ────────────────────────────────────

    private suspend fun trackDestination(
        destIp: String, destPort: Int, timestamp: Long, packetSize: Int
    ) = mutex.withLock {
        val key = "$destIp:$destPort"

        val profile = destinations.getOrPut(key) {
            MutableDestProfile(destIp, destPort)
        }
        profile.timestamps.add(timestamp)
        profile.packetSizes.add(packetSize)
        profile.totalBytes += packetSize

        // Trim old entries from this profile (keep timestamps and sizes aligned)
        val cutoff = timestamp - PROFILE_WINDOW_MS
        val pairs = profile.timestamps.zip(profile.packetSizes)
        val kept = pairs.filter { (t, _) -> t >= cutoff }
        profile.timestamps.clear()
        profile.packetSizes.clear()
        kept.forEach { (t, s) ->
            profile.timestamps.add(t)
            profile.packetSizes.add(s)
        }
        profile.totalBytes = profile.packetSizes.sumOf { it.toLong() }

        // LRU eviction
        while (destinations.size > MAX_DESTINATIONS) {
            val eldest = destinations.entries.firstOrNull() ?: break
            destinations.remove(eldest.key)
        }
    }

    /** Snapshot current destination profiles (for beacon detection rule). */
    suspend fun getDestinationProfiles(): List<DestinationProfile> = mutex.withLock {
        destinations.map { (_, p) ->
            DestinationProfile(
                destIp = p.destIp,
                destPort = p.destPort,
                connectionTimestamps = p.timestamps.toList(),
                packetSizes = p.packetSizes.toList(),
                totalBytes = p.totalBytes,
                ja3Hashes = p.ja3Hashes.toSet(),
                sniHostnames = p.sniHostnames.toSet()
            )
        }
    }

    // ── Internal ────────────────────────────────────────────────

    private class MutableDestProfile(
        val destIp: String,
        val destPort: Int,
        val timestamps: MutableList<Long> = mutableListOf(),
        val packetSizes: MutableList<Int> = mutableListOf(),
        var totalBytes: Long = 0,
        val ja3Hashes: MutableSet<String> = mutableSetOf(),
        val sniHostnames: MutableSet<String> = mutableSetOf()
    )
}
