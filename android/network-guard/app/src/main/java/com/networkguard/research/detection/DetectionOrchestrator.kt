package com.networkguard.research.detection

import android.content.Context
import android.util.Log
import com.networkguard.research.detection.model.RiskAssessment
import com.networkguard.research.detection.rules.CorrelationRule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.StateFlow

/**
 * Top-level wiring class.
 *
 * Owns the [SignalBus], [CorrelationEngine], and [RiskScorer].
 * Subsystems push [com.networkguard.research.detection.model.DetectionSignal]s
 * onto [signalBus]; correlation rules are registered via [registerRule].
 *
 * Lifecycle: created in [com.networkguard.research.NetworkGuardApp]. May be
 * started at app startup for passive correlation; [com.networkguard.research.vpn.GuardVpnService]
 * does not stop the orchestrator when the VPN stops.
 *
 * This is the "brain" — all intelligence flows through here.
 */
class DetectionOrchestrator(
    @Suppress("unused") private val appContext: Context,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "DetectionOrch"
    }

    val signalBus = SignalBus()

    private val correlationEngine = CorrelationEngine(signalBus, scope)
    private val riskScorer = RiskScorer(signalBus, scope)

    /** UI observes this for the risk gauge / dashboard. */
    val riskAssessment: StateFlow<RiskAssessment> = riskScorer.assessment

    /** UI observes this for the alerts list. */
    val recentSignals = signalBus.recentSignals

    /** Active correlation-produced signals. */
    val activeCorrelations = correlationEngine.activeCorrelations

    private var started = false

    // ── Rule registration ───────────────────────────────────────

    fun registerRule(rule: CorrelationRule) {
        correlationEngine.registerRule(rule)
    }

    fun registerRules(vararg rules: CorrelationRule) {
        correlationEngine.registerRules(*rules)
    }

    // ── Lifecycle ───────────────────────────────────────────────

    fun start() {
        if (started) return
        started = true
        riskScorer.start()
        correlationEngine.start()
        Log.i(TAG, "Detection orchestrator started")
    }

    fun stop() {
        if (!started) return
        started = false
        correlationEngine.stop()
        riskScorer.stop()
        Log.i(TAG, "Detection orchestrator stopped")
    }

    fun isStarted(): Boolean = started

    /** Force a risk recomputation (e.g., after blocklist update). */
    suspend fun recomputeRisk() = riskScorer.forceRecompute()
}
