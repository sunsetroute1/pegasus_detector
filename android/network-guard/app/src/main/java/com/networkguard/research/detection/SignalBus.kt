package com.networkguard.research.detection

import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSource
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Central event bus for all detection signals.
 */
class SignalBus {

    companion object {
        private const val MAX_WINDOW = 2000
        private const val DEFAULT_WINDOW_MS = 60 * 60 * 1000L
    }

    private val _signals = MutableSharedFlow<DetectionSignal>(
        replay = 0,
        extraBufferCapacity = 512
    )
    val signals: SharedFlow<DetectionSignal> = _signals.asSharedFlow()

    private val _recentSignals = MutableStateFlow<List<DetectionSignal>>(emptyList())
    val recentSignals: StateFlow<List<DetectionSignal>> = _recentSignals.asStateFlow()

    private val mutex = Mutex()
    private val window = ArrayDeque<DetectionSignal>(MAX_WINDOW)

    suspend fun emit(signal: DetectionSignal) {
        mutex.withLock {
            window.addLast(signal)
            trimWindow()
            _recentSignals.value = window.toList()
        }
        _signals.emit(signal)
    }

    suspend fun signalsInWindow(durationMs: Long = DEFAULT_WINDOW_MS): List<DetectionSignal> =
        mutex.withLock {
            val cutoff = System.currentTimeMillis() - durationMs
            window.filter { it.timestamp >= cutoff }
        }

    suspend fun signalsByType(type: String, durationMs: Long = DEFAULT_WINDOW_MS): List<DetectionSignal> =
        mutex.withLock {
            val cutoff = System.currentTimeMillis() - durationMs
            window.filter { it.type == type && it.timestamp >= cutoff }
        }

    suspend fun signalsBySource(source: SignalSource, durationMs: Long = DEFAULT_WINDOW_MS): List<DetectionSignal> =
        mutex.withLock {
            val cutoff = System.currentTimeMillis() - durationMs
            window.filter { it.source == source && it.timestamp >= cutoff }
        }

    suspend fun signalsByTypeAndSource(
        type: String,
        source: SignalSource,
        durationMs: Long = DEFAULT_WINDOW_MS
    ): List<DetectionSignal> = mutex.withLock {
        val cutoff = System.currentTimeMillis() - durationMs
        window.filter {
            it.type == type && it.source == source && it.timestamp >= cutoff
        }
    }

    suspend fun countAboveSeverity(
        minSeverity: Float,
        durationMs: Long = DEFAULT_WINDOW_MS
    ): Int = mutex.withLock {
        val cutoff = System.currentTimeMillis() - durationMs
        window.count { it.timestamp >= cutoff && it.severity.weight >= minSeverity }
    }

    private fun trimWindow() {
        while (window.size > MAX_WINDOW) window.removeFirst()
        val cutoff = System.currentTimeMillis() - DEFAULT_WINDOW_MS
        while (window.isNotEmpty() && window.first().timestamp < cutoff) {
            window.removeFirst()
        }
    }
}
