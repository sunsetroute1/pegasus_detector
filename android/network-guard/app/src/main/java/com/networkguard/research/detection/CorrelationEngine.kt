package com.networkguard.research.detection

import android.util.Log
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSource
import com.networkguard.research.detection.rules.CorrelationRule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Periodically evaluates all registered [CorrelationRule]s against the
 * current [SignalBus] window. Produces new CORRELATION-source signals
 * when rules fire, which are pushed back onto the bus.
 *
 * Also runs in reactive mode: on every new HIGH/CRITICAL signal,
 * an immediate evaluation pass is triggered.
 */
class CorrelationEngine(
    private val bus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "CorrelationEngine"
        /** Periodic sweep interval. */
        private const val SWEEP_INTERVAL_MS = 30_000L
        /** Cooldown per rule — avoid duplicate firings. */
        private const val RULE_COOLDOWN_MS = 60_000L
    }

    private val rules = mutableListOf<CorrelationRule>()
    private val lastFired = mutableMapOf<String, Long>()  // ruleId → epoch

    private val runMutex = Mutex()

    private var sweepJob: Job? = null
    private var reactiveJob: Job? = null

    private val _activeCorrelations = MutableStateFlow<List<DetectionSignal>>(emptyList())
    val activeCorrelations: StateFlow<List<DetectionSignal>> = _activeCorrelations.asStateFlow()

    // ── Registration ────────────────────────────────────────────

    fun registerRule(rule: CorrelationRule) {
        rules.add(rule)
        Log.d(TAG, "Registered rule: ${rule.id} — ${rule.name}")
    }

    fun registerRules(vararg ruleList: CorrelationRule) {
        ruleList.forEach { registerRule(it) }
    }

    // ── Lifecycle ───────────────────────────────────────────────

    fun start() {
        sweepJob = scope.launch { periodicSweep() }
        reactiveJob = scope.launch { reactiveSweep() }
        Log.i(TAG, "Started with ${rules.size} rules")
    }

    fun stop() {
        sweepJob?.cancel()
        reactiveJob?.cancel()
        Log.i(TAG, "Stopped")
    }

    // ── Periodic evaluation ─────────────────────────────────────

    private suspend fun periodicSweep() {
        while (scope.isActive) {
            delay(SWEEP_INTERVAL_MS)
            runAllRules()
        }
    }

    /** Triggered immediately on high-severity incoming signals. */
    private suspend fun reactiveSweep() {
        bus.signals.collect { signal ->
            if (signal.source != SignalSource.CORRELATION &&
                signal.severity.weight >= 0.5f
            ) {
                runAllRules()
            }
        }
    }

    private suspend fun runAllRules() = runMutex.withLock {
        val now = System.currentTimeMillis()
        val newCorrelations = mutableListOf<DetectionSignal>()

        for (rule in rules) {
            if (!rule.enabled) continue
            val lastTime = lastFired[rule.id] ?: 0L
            if (now - lastTime < RULE_COOLDOWN_MS) continue

            try {
                val results = rule.evaluate(bus)
                if (results.isNotEmpty()) {
                    lastFired[rule.id] = now
                    results.forEach { signal ->
                        bus.emit(signal)
                        newCorrelations.add(signal)
                    }
                    Log.d(TAG, "Rule '${rule.id}' fired ${results.size} signal(s)")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Rule '${rule.id}' threw", e)
            }
        }

        if (newCorrelations.isNotEmpty()) {
            _activeCorrelations.value = newCorrelations
        }
    }
}
