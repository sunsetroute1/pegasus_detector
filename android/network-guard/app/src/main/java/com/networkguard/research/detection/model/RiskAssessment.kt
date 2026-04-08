package com.networkguard.research.detection.model

/**
 * Overall device risk posture computed by RiskScorer (future).
 */
data class RiskAssessment(
    val overallScore: Float,
    val category: RiskCategory,
    val activeSignals: List<DetectionSignal>,
    val explanations: List<RiskExplanation>,
    val timestamp: Long = System.currentTimeMillis()
) {
    companion object {
        val EMPTY = RiskAssessment(
            overallScore = 0f,
            category = RiskCategory.LOW,
            activeSignals = emptyList(),
            explanations = emptyList()
        )
    }
}

enum class RiskCategory(val floor: Float, val label: String) {
    LOW(0f, "Low"),
    MODERATE(15f, "Moderate"),
    ELEVATED(35f, "Elevated"),
    HIGH(55f, "High"),
    CRITICAL(80f, "Critical");

    companion object {
        fun fromScore(score: Float): RiskCategory =
            entries.sortedByDescending { it.floor }.firstOrNull { score >= it.floor } ?: LOW
    }
}

data class RiskExplanation(
    val title: String,
    val detail: String,
    val severity: SignalSeverity,
    val recommendation: String,
    val signalIds: List<String> = emptyList()
)
