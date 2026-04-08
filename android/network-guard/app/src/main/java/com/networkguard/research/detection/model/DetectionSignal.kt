package com.networkguard.research.detection.model

import java.util.UUID

/** Source subsystem that generated this signal. */
enum class SignalSource {
    NETWORK,
    DNS,
    DEVICE_AUDIT,
    SENSOR,
    SYSTEM,
    THREAT_INTEL,
    CORRELATION
}

/** Severity — weight is used by the RiskScorer. */
enum class SignalSeverity(val weight: Float) {
    INFO(0.05f),
    LOW(0.15f),
    MEDIUM(0.35f),
    HIGH(0.65f),
    CRITICAL(1.0f)
}

/**
 * Atomic unit of detection intelligence.
 *
 * Subsystems push [DetectionSignal]s onto the [com.networkguard.research.detection.SignalBus].
 */
data class DetectionSignal(
    val id: String = UUID.randomUUID().toString(),
    val timestamp: Long = System.currentTimeMillis(),
    val source: SignalSource,
    val type: String,
    val severity: SignalSeverity,
    val confidence: Float,
    val metadata: Map<String, String> = emptyMap(),
    val description: String = "",
    val relatedSignalIds: List<String> = emptyList()
) {
    val score: Float get() = severity.weight * confidence
}
