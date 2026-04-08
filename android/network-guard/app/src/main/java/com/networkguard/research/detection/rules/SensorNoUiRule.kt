package com.networkguard.research.detection.rules

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource

/**
 * Detects sensor access (mic, camera) when no legitimate UI is visible.
 *
 * Graphite/Pegasus-class spyware activates:
 *   - Microphone for ambient recording
 *   - Camera for photo capture
 *   - Location for tracking
 *
 * These sensors are accessed with NO visible activity. This is one of the
 * strongest behavioral signals available without root.
 *
 * Detection method:
 *   1. Find SENSOR signals where foreground=false.
 *   2. Cross-reference with SYSTEM screen_off signals.
 *   3. Mic/camera access while screen off + no foreground app = CRITICAL.
 *   4. Mic/camera access while foreground app doesn't match accessing
 *      package = HIGH.
 *
 * Android 12+ shows mic/camera indicators in status bar, but spyware
 * may finish before the user notices. This rule provides persistent alerting.
 */
class SensorNoUiRule : CorrelationRule {

    override val id = "sensor_no_ui"
    override val name = "Sensor Access Without Visible UI"
    override val description =
        "Detects mic/camera access when no app UI is visible to the user"
    override var enabled = true

    companion object {
        private const val ANALYSIS_WINDOW_MS = 30 * 60 * 1000L

        /** Sensor types that are high-signal for spyware. */
        private val HIGH_SIGNAL_SENSORS = setOf("MICROPHONE", "CAMERA")
    }

    override suspend fun evaluate(bus: SignalBus): List<DetectionSignal> {
        val results = mutableListOf<DetectionSignal>()

        val sensorSignals = bus.signalsBySource(SignalSource.SENSOR, ANALYSIS_WINDOW_MS)
        if (sensorSignals.isEmpty()) return emptyList()

        // Check for screen state
        val systemSignals = bus.signalsBySource(SignalSource.SYSTEM, ANALYSIS_WINDOW_MS)
        val lastScreenOff = systemSignals
            .filter { it.type == "screen_off" }
            .maxByOrNull { it.timestamp }
            ?.timestamp ?: 0L
        val lastScreenOn = systemSignals
            .filter { it.type == "screen_on" || it.type == "user_present" }
            .maxByOrNull { it.timestamp }
            ?.timestamp ?: 0L
        val screenIsOff = lastScreenOff > lastScreenOn

        for (signal in sensorSignals) {
            val sensorType = signal.metadata["sensorType"] ?: continue
            val isForeground = signal.metadata["foreground"] == "true"
            val packageName = signal.metadata["packageName"] ?: "unknown"
            val isHighSignalSensor = sensorType in HIGH_SIGNAL_SENSORS

            if (!isHighSignalSensor) continue
            if (isForeground) continue  // legitimate foreground use

            // Determine severity based on screen state + sensor type
            val wasScreenOff = signal.timestamp > lastScreenOff &&
                signal.timestamp < lastScreenOn.coerceAtLeast(signal.timestamp + 1)

            val (severity, confidence) = when {
                // Screen off + mic/camera = strongest signal
                screenIsOff || wasScreenOff -> SignalSeverity.CRITICAL to 0.9f
                // Screen on but no foreground UI for the accessing app
                !isForeground && isHighSignalSensor -> SignalSeverity.HIGH to 0.75f
                else -> SignalSeverity.MEDIUM to 0.5f
            }

            val durationStr = signal.metadata["durationMs"]?.let { "${it}ms" } ?: "unknown"

            results.add(
                DetectionSignal(
                    source = SignalSource.CORRELATION,
                    type = "sensor_no_ui_${sensorType.lowercase()}",
                    severity = severity,
                    confidence = confidence,
                    description = "$sensorType accessed by $packageName in background " +
                        "(screen ${if (screenIsOff) "OFF" else "on"}, " +
                        "duration: $durationStr)",
                    metadata = mapOf(
                        "sensorType" to sensorType,
                        "packageName" to packageName,
                        "screenOff" to screenIsOff.toString(),
                        "foreground" to "false",
                        "durationMs" to (signal.metadata["durationMs"] ?: "0"),
                        "ruleId" to id
                    ),
                    relatedSignalIds = listOf(signal.id)
                )
            )
        }
        return results
    }
}
