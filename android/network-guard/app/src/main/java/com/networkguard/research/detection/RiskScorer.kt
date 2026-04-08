package com.networkguard.research.detection

import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.RiskAssessment
import com.networkguard.research.detection.model.RiskCategory
import com.networkguard.research.detection.model.RiskExplanation
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Consumes [DetectionSignal]s from the [SignalBus] and computes an
 * aggregate [RiskAssessment] with full explainability.
 *
 * Scoring approach (no ML, deterministic, auditable):
 *
 *   1. Collect all signals in the active window.
 *   2. De-duplicate by type+destIp (keep highest score).
 *   3. Apply source multipliers (CORRELATION signals weigh more).
 *   4. Sum weighted scores, cap at 100.
 *   5. Generate [RiskExplanation]s for every signal above LOW.
 *
 * The resulting [RiskAssessment] drives the UI risk gauge.
 */
class RiskScorer(
    private val bus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        /** Signals older than this are excluded from scoring. */
        private const val SCORING_WINDOW_MS = 30 * 60 * 1000L  // 30 min

        /** Source multipliers — correlated findings weigh more. */
        private val SOURCE_MULTIPLIER = mapOf(
            SignalSource.CORRELATION to 1.5f,
            SignalSource.THREAT_INTEL to 1.3f,
            SignalSource.SENSOR to 1.2f,
            SignalSource.NETWORK to 1.0f,
            SignalSource.DNS to 1.0f,
            SignalSource.DEVICE_AUDIT to 0.8f,
            SignalSource.SYSTEM to 0.7f
        )

        /** Max per-signal contribution (prevents a single signal from dominating). */
        private const val MAX_SIGNAL_CONTRIBUTION = 25f
    }

    private val _assessment = MutableStateFlow(RiskAssessment.EMPTY)
    val assessment: StateFlow<RiskAssessment> = _assessment.asStateFlow()

    private var collectJob: Job? = null

    fun start() {
        if (collectJob != null) return
        collectJob = scope.launch {
            bus.signals.collect { recompute() }
        }
    }

    fun stop() {
        collectJob?.cancel()
        collectJob = null
    }

    suspend fun forceRecompute() = recompute()

    // ── Core scoring ────────────────────────────────────────────

    private suspend fun recompute() {
        val signals = bus.signalsInWindow(SCORING_WINDOW_MS)
        if (signals.isEmpty()) {
            _assessment.value = RiskAssessment.EMPTY
            return
        }

        // De-duplicate: keep highest-scoring signal per (type, destIp/pkg)
        val deduped = dedup(signals)

        // Score
        var rawScore = 0f
        val explanations = mutableListOf<RiskExplanation>()

        for (signal in deduped) {
            val multiplier = SOURCE_MULTIPLIER[signal.source] ?: 1.0f
            val contribution = (signal.score * multiplier * 100f)
                .coerceAtMost(MAX_SIGNAL_CONTRIBUTION)
            rawScore += contribution

            if (signal.severity.weight >= SignalSeverity.LOW.weight) {
                explanations.add(buildExplanation(signal, contribution))
            }
        }

        val capped = rawScore.coerceIn(0f, 100f)

        _assessment.value = RiskAssessment(
            overallScore = capped,
            category = RiskCategory.fromScore(capped),
            activeSignals = deduped,
            explanations = explanations.sortedByDescending { it.severity.weight }
        )
    }

    // ── De-duplication ──────────────────────────────────────────

    private fun dedup(signals: List<DetectionSignal>): List<DetectionSignal> {
        // Key: type + primary metadata value (destIp OR packageName)
        val map = mutableMapOf<String, DetectionSignal>()
        for (s in signals) {
            val primaryMeta = s.metadata["destIp"]
                ?: s.metadata["packageName"]
                ?: s.metadata["sensorType"]
                ?: ""
            val key = "${s.type}|$primaryMeta"
            val existing = map[key]
            if (existing == null || s.score > existing.score) {
                map[key] = s
            }
        }
        return map.values.toList()
    }

    // ── Explainability ──────────────────────────────────────────

    private fun buildExplanation(
        signal: DetectionSignal,
        contribution: Float
    ): RiskExplanation {
        val rec = when {
            signal.type.contains("beacon") ->
                "Investigate the destination IP. Consider blocking it."
            signal.type.contains("sensor") ->
                "Check which app accessed the sensor. Revoke permissions if unexpected."
            signal.type.contains("notif_burst") ->
                "A network burst followed a notification — possible exploit trigger."
            signal.type.contains("idle_activity") ->
                "Unexpected network activity while device was idle."
            signal.type.contains("ja3_known_bad") ->
                "TLS fingerprint matches known spyware. High confidence indicator."
            signal.type.contains("ioc_match") ->
                "Connection to a known indicator of compromise."
            signal.type.contains("audit") ->
                "Device configuration weakness. Follow the recommendation."
            else ->
                "Review the alert details and take appropriate action."
        }

        return RiskExplanation(
            title = signal.description.ifBlank { signal.type },
            detail = "Score contribution: +${"%.1f".format(contribution)} " +
                    "(${signal.source.name}, ${signal.severity.name}, " +
                    "confidence ${"%.0f".format(signal.confidence * 100)}%)",
            severity = signal.severity,
            recommendation = rec,
            signalIds = listOf(signal.id)
        )
    }
}
