package com.networkguard.research.detection.rules

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource

/**
 * Detects unexpected outbound network activity while the device is idle.
 *
 * "Idle" = screen off AND no recent user interaction for [IDLE_THRESHOLD_MS].
 *
 * Spyware often operates primarily when the device is idle:
 *   - Less chance the user notices battery drain / heat
 *   - Screen-off = mic recording is undetectable visually
 *   - Exfiltration happens in long screen-off windows (overnight)
 *
 * Detection:
 *   1. Identify idle periods from SYSTEM screen_off / user_present signals.
 *   2. During idle, count outbound NETWORK signals.
 *   3. Flag if connections exceed [IDLE_CONNECTION_THRESHOLD] to
 *      [MIN_UNIQUE_DESTS]+ unique destinations.
 *   4. Higher severity for large data volumes or unusual ports.
 *
 * False positives:
 *   - Email sync, cloud backup, push keep-alive are normal idle traffic
 *   - We require multiple unique destinations to filter single-service syncs
 *   - Future: per-app baseline of normal idle behavior
 */
class IdleActivityRule : CorrelationRule {

    override val id = "idle_activity"
    override val name = "Idle Device Network Activity"
    override val description =
        "Detects unusual outbound network activity while screen is off and device idle"
    override var enabled = true

    companion object {
        /** How long screen must be off before we consider device "idle". */
        private const val IDLE_THRESHOLD_MS = 5 * 60 * 1000L  // 5 min
        /** Minimum connections during idle to flag. */
        private const val IDLE_CONNECTION_THRESHOLD = 8
        /** Minimum unique destination IPs. */
        private const val MIN_UNIQUE_DESTS = 3
        /** Analysis window. */
        private const val ANALYSIS_WINDOW_MS = 60 * 60 * 1000L  // 60 min
    }

    override suspend fun evaluate(bus: SignalBus): List<DetectionSignal> {
        val results = mutableListOf<DetectionSignal>()
        val now = System.currentTimeMillis()

        // Determine idle periods
        val systemSignals = bus.signalsBySource(SignalSource.SYSTEM, ANALYSIS_WINDOW_MS)
            .sortedBy { it.timestamp }

        val idlePeriods = findIdlePeriods(systemSignals, now)
        if (idlePeriods.isEmpty()) return emptyList()

        val networkSignals = bus.signalsBySource(SignalSource.NETWORK, ANALYSIS_WINDOW_MS)
        if (networkSignals.isEmpty()) return emptyList()

        for ((idleStart, idleEnd) in idlePeriods) {
            val idleNetwork = networkSignals.filter { it.timestamp in idleStart..idleEnd }
            if (idleNetwork.size < IDLE_CONNECTION_THRESHOLD) continue

            val uniqueDests = idleNetwork.mapNotNull { it.metadata["destIp"] }.toSet()
            if (uniqueDests.size < MIN_UNIQUE_DESTS) continue

            // Calculate total bytes if available
            val totalBytes = idleNetwork.sumOf {
                it.metadata["packetSize"]?.toLongOrNull() ?: 0L
            }

            // Check for unusual ports (not 80, 443, 53)
            val unusualPorts = idleNetwork.mapNotNull { it.metadata["destPort"] }
                .filter { it != "80" && it != "443" && it != "53" }
                .toSet()

            val confidence = when {
                unusualPorts.isNotEmpty() && uniqueDests.size >= 5 -> 0.85f
                uniqueDests.size >= 5 -> 0.7f
                unusualPorts.isNotEmpty() -> 0.65f
                else -> 0.5f
            }

            val severity = when {
                confidence >= 0.8f -> SignalSeverity.HIGH
                confidence >= 0.6f -> SignalSeverity.MEDIUM
                else -> SignalSeverity.LOW
            }

            val idleDurationMin = (idleEnd - idleStart) / 60_000L
            val bytesKb = totalBytes / 1024

            val transferDetail = buildString {
                append("(${bytesKb}KB transferred")
                if (unusualPorts.isNotEmpty()) {
                    append(", unusual ports: ")
                    append(unusualPorts.joinToString(","))
                }
                append(")")
            }

            results.add(
                DetectionSignal(
                    source = SignalSource.CORRELATION,
                    type = "idle_activity_burst",
                    severity = severity,
                    confidence = confidence,
                    description = "${idleNetwork.size} connections to " +
                        "${uniqueDests.size} destinations during " +
                        "${idleDurationMin}min idle period $transferDetail",
                    metadata = mapOf(
                        "connectionCount" to idleNetwork.size.toString(),
                        "uniqueDests" to uniqueDests.joinToString(","),
                        "totalBytes" to totalBytes.toString(),
                        "unusualPorts" to unusualPorts.joinToString(","),
                        "idleDurationMs" to (idleEnd - idleStart).toString(),
                        "ruleId" to id
                    ),
                    relatedSignalIds = idleNetwork.map { it.id }
                )
            )
        }
        return results
    }

    /**
     * Extract idle periods: screen_off + [IDLE_THRESHOLD_MS] elapsed
     * before next screen_on.
     */
    private fun findIdlePeriods(
        systemSignals: List<DetectionSignal>,
        now: Long
    ): List<Pair<Long, Long>> {
        val periods = mutableListOf<Pair<Long, Long>>()
        var screenOffAt: Long? = null

        for (signal in systemSignals) {
            when (signal.type) {
                "screen_off" -> {
                    if (screenOffAt == null) screenOffAt = signal.timestamp
                }
                "screen_on", "user_present" -> {
                    screenOffAt?.let { offAt ->
                        val idleStart = offAt + IDLE_THRESHOLD_MS
                        val idleEnd = signal.timestamp
                        if (idleEnd > idleStart) {
                            periods.add(idleStart to idleEnd)
                        }
                    }
                    screenOffAt = null
                }
            }
        }

        // If screen is currently off, use 'now' as end
        screenOffAt?.let { offAt ->
            val idleStart = offAt + IDLE_THRESHOLD_MS
            if (now > idleStart) {
                periods.add(idleStart to now)
            }
        }

        return periods
    }
}
