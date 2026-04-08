package com.networkguard.research.detection.rules

import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal

/**
 * A correlation rule evaluates the current signal window and
 * produces zero or more new [DetectionSignal]s of source CORRELATION.
 */
interface CorrelationRule {

    val id: String
    val name: String
    val description: String
    var enabled: Boolean

    suspend fun evaluate(bus: SignalBus): List<DetectionSignal>
}
