package com.networkguard.research.detection.rules

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource

/**
 * Detects network bursts immediately following push notifications.
 *
 * Zero-click exploit chain:
 *   1. Attacker sends crafted push / message
 *   2. Device receives notification
 *   3. Exploit fires (parser vulnerability)
 *   4. Implant initiates C2 connections ← DETECTED HERE
 *
 * Detection method:
 *   1. Find SYSTEM signals of type "notification_posted" or "push_received".
 *   2. For each, check if there's a burst of NETWORK signals within
 *      [BURST_WINDOW_MS] afterward.
 *   3. A "burst" = [MIN_BURST_CONNECTIONS]+ connections in the window.
 *   4. Extra weight if the destinations are unusual / not previously seen.
 *
 * False positive mitigation:
 *   - Chat apps legitimately fetch media after notification
 *   - We require connections to UNIQUE destinations (not just one CDN)
 *   - Future: whitelist known-good destination sets per app
 */
class PostNotifBurstRule : CorrelationRule {

    override val id = "post_notif_burst"
    override val name = "Post-Notification Network Burst"
    override val description =
        "Detects suspicious outbound connection bursts following push notifications"
    override var enabled = true

    companion object {
        /** Time window after notification to look for bursts. */
        private const val BURST_WINDOW_MS = 5_000L  // 5 seconds
        /** Minimum connections in the burst window to flag. */
        private const val MIN_BURST_CONNECTIONS = 3
        /** Minimum unique destination IPs to be suspicious. */
        private const val MIN_UNIQUE_DESTS = 2
        /** Overall analysis window. */
        private const val ANALYSIS_WINDOW_MS = 30 * 60 * 1000L  // 30 min
    }

    override suspend fun evaluate(bus: SignalBus): List<DetectionSignal> {
        val results = mutableListOf<DetectionSignal>()

        // Get notification / push events
        val notifSignals = bus.signalsBySource(SignalSource.SYSTEM, ANALYSIS_WINDOW_MS)
            .filter {
                it.type == "notification_posted" || it.type == "push_received"
            }

        if (notifSignals.isEmpty()) return emptyList()

        val networkSignals = bus.signalsBySource(SignalSource.NETWORK, ANALYSIS_WINDOW_MS)
        if (networkSignals.isEmpty()) return emptyList()

        for (notif in notifSignals) {
            val burstStart = notif.timestamp
            val burstEnd = burstStart + BURST_WINDOW_MS

            // Find network signals in the burst window
            val burst = networkSignals.filter { net ->
                net.timestamp in burstStart..burstEnd
            }

            if (burst.size < MIN_BURST_CONNECTIONS) continue

            // Count unique destination IPs
            val uniqueDests = burst.mapNotNull { it.metadata["destIp"] }.toSet()
            if (uniqueDests.size < MIN_UNIQUE_DESTS) continue

            val confidence = when {
                burst.size >= 10 && uniqueDests.size >= 4 -> 0.85f
                burst.size >= 6 -> 0.7f
                else -> 0.5f
            }

            val severity = when {
                confidence >= 0.8f -> SignalSeverity.HIGH
                confidence >= 0.6f -> SignalSeverity.MEDIUM
                else -> SignalSeverity.LOW
            }

            val notifPkg = notif.metadata["packageName"] ?: "unknown"
            val delayMs = burst.minOf { it.timestamp } - notif.timestamp

            results.add(
                DetectionSignal(
                    source = SignalSource.CORRELATION,
                    type = "post_notif_burst",
                    severity = severity,
                    confidence = confidence,
                    description = "${burst.size} connections to ${uniqueDests.size} " +
                        "destinations within ${BURST_WINDOW_MS}ms of notification " +
                        "from $notifPkg (delay: ${delayMs}ms)",
                    metadata = mapOf(
                        "triggerPackage" to notifPkg,
                        "burstCount" to burst.size.toString(),
                        "uniqueDests" to uniqueDests.joinToString(","),
                        "delayMs" to delayMs.toString(),
                        "ruleId" to id
                    ),
                    relatedSignalIds = listOf(notif.id) + burst.map { it.id }
                )
            )
        }
        return results
    }
}
