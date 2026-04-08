package com.networkguard.research.audit.model

/**
 * Result of a single audit check.
 */
data class AuditCheck(
    val id: String,
    val category: AuditCategory,
    val title: String,
    val description: String,
    val status: AuditStatus,
    val severity: AuditSeverity,
    val recommendation: String,
    val metadata: Map<String, String> = emptyMap()
)

enum class AuditCategory {
    PATCH_LEVEL,
    ATTACK_SURFACE,
    PERMISSIONS,
    DEVICE_INTEGRITY,
    APP_HYGIENE
}

enum class AuditStatus {
    PASS,
    WARN,
    FAIL,
    UNKNOWN
}

enum class AuditSeverity(val weight: Float) {
    INFO(0.1f),
    LOW(0.25f),
    MEDIUM(0.5f),
    HIGH(0.75f),
    CRITICAL(1.0f)
}

/**
 * Aggregate audit report.
 */
data class AuditReport(
    val timestamp: Long = System.currentTimeMillis(),
    val checks: List<AuditCheck> = emptyList(),
    val overallScore: Int = 100  // 0–100, 100 = all passing
) {
    val passCount get() = checks.count { it.status == AuditStatus.PASS }
    val warnCount get() = checks.count { it.status == AuditStatus.WARN }
    val failCount get() = checks.count { it.status == AuditStatus.FAIL }

    companion object {
        val EMPTY = AuditReport()
    }
}
