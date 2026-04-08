package com.networkguard.research.detection.rules

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource

/**
 * Detects regular "beaconing" — periodic C2 check-ins.
 *
 * Spyware implants phone home at regular intervals to:
 *   - Report status
 *   - Receive tasking
 *   - Exfiltrate data in small chunks
 *
 * Detection method:
 *   1. Collect all NETWORK-source "connection" signals per destination IP.
 *   2. Compute inter-arrival time coefficient of variation (CV).
 *   3. CV < 0.3  with count >= 5 → beaconing detected.
 *   4. Lower CV = more regular = higher confidence.
 *
 * Real-world context:
 *   - Pegasus C2 beacons every 5–60 min depending on config
 *   - Graphite reportedly uses shorter intervals during active collection
 *   - Legitimate apps (mail sync, push keep-alive) also beacon,
 *     so we cross-reference against known-good package signatures (future)
 */
class BeaconDetectionRule : CorrelationRule {

    override val id = "beacon_detection"
    override val name = "C2 Beacon Detection"
    override val description =
        "Detects regular periodic connections to a single destination (beaconing pattern)"
    override var enabled = true

    companion object {
        /** Minimum connections to a single dest before we evaluate. */
        private const val MIN_CONNECTIONS = 5
        /** CV threshold — below this is suspiciously regular. */
        private const val CV_THRESHOLD = 0.30
        /** High confidence threshold. */
        private const val CV_HIGH_CONFIDENCE = 0.15
        /** Window to look back. */
        private const val WINDOW_MS = 60 * 60 * 1000L  // 60 min
        /** Minimum mean interval — ignore sub-second bursts (not beacons). */
        private const val MIN_MEAN_INTERVAL_MS = 10_000L  // 10 sec
    }

    override suspend fun evaluate(bus: SignalBus): List<DetectionSignal> {
        val networkSignals = bus.signalsBySource(SignalSource.NETWORK, WINDOW_MS)
        if (networkSignals.size < MIN_CONNECTIONS) return emptyList()

        // Group by destination IP
        val byDest = networkSignals
            .filter { it.metadata.containsKey("destIp") }
            .groupBy { it.metadata["destIp"]!! }

        val results = mutableListOf<DetectionSignal>()

        for ((destIp, signals) in byDest) {
            if (signals.size < MIN_CONNECTIONS) continue

            val timestamps = signals.map { it.timestamp }.sorted()
            val intervals = timestamps.zipWithNext { a, b -> (b - a).toDouble() }
            if (intervals.isEmpty()) continue

            val mean = intervals.average()
            if (mean < MIN_MEAN_INTERVAL_MS) continue  // too fast, likely normal traffic

            val variance = intervals.map { (it - mean) * (it - mean) }.average()
            val stdDev = kotlin.math.sqrt(variance)
            val cv = if (mean > 0) stdDev / mean else Double.MAX_VALUE

            if (cv < CV_THRESHOLD) {
                val confidence = when {
                    cv < CV_HIGH_CONFIDENCE -> 0.9f
                    cv < 0.20 -> 0.75f
                    else -> 0.55f
                }
                val severity = when {
                    cv < CV_HIGH_CONFIDENCE && signals.size >= 10 -> SignalSeverity.HIGH
                    cv < 0.20 -> SignalSeverity.MEDIUM
                    else -> SignalSeverity.LOW
                }
                val intervalSec = (mean / 1000).toLong()
                val port = signals.firstOrNull()?.metadata?.get("destPort") ?: "?"

                results.add(
                    DetectionSignal(
                        source = SignalSource.CORRELATION,
                        type = "beacon_detected",
                        severity = severity,
                        confidence = confidence,
                        description = "Beaconing to $destIp:$port — " +
                            "interval ~${intervalSec}s, CV=${"%.3f".format(cv)}, " +
                            "${signals.size} connections",
                        metadata = mapOf(
                            "destIp" to destIp,
                            "destPort" to port,
                            "meanIntervalMs" to mean.toLong().toString(),
                            "cv" to "%.4f".format(cv),
                            "connectionCount" to signals.size.toString(),
                            "ruleId" to id
                        ),
                        relatedSignalIds = signals.map { it.id }
                    )
                )
            }
        }
        return results
    }
}
