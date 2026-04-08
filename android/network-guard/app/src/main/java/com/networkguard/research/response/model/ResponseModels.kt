package com.networkguard.research.response.model

import kotlinx.serialization.Serializable

/**
 * A response action that can be taken when threats are detected.
 */
data class ResponseAction(
    val id: String,
    val type: ResponseType,
    val triggerSignalId: String,
    val description: String,
    val timestamp: Long = System.currentTimeMillis(),
    val status: ActionStatus = ActionStatus.PENDING,
    val metadata: Map<String, String> = emptyMap()
)

enum class ResponseType {
    /** Show user a warning notification. */
    SOFT_WARN,
    /** Block specific IP via VPN sinkhole (add to runtime blocklist). */
    HARD_BLOCK_IP,
    /** Block specific domain via DNS intercept. */
    HARD_BLOCK_DOMAIN,
    /** Kill-switch: block all non-essential traffic. */
    KILL_SWITCH,
    /** Capture forensic snapshot for evidence. */
    EVIDENCE_SNAPSHOT,
    /** Guide user through escalation steps. */
    ESCALATION_GUIDE
}

enum class ActionStatus {
    PENDING,
    EXECUTED,
    DISMISSED,
    FAILED
}

/**
 * Kill-switch configuration.
 * When active, only whitelisted destinations are allowed.
 */
@Serializable
data class KillSwitchConfig(
    val active: Boolean = false,
    val activatedAt: Long = 0,
    val reason: String = "",
    /** Only these destinations are allowed during kill-switch. */
    val allowedDomains: List<String> = listOf(
        "connectivitycheck.gstatic.com",  // Android connectivity check
        "dns.google",
        "1.1.1.1"
    ),
    val allowedIps: List<String> = listOf(
        "8.8.8.8", "8.8.4.4",   // Google DNS
        "1.1.1.1", "1.0.0.1"    // Cloudflare DNS
    )
)

/**
 * Escalation guidance step.
 */
data class EscalationStep(
    val order: Int,
    val title: String,
    val description: String,
    val actionUrl: String? = null
)
