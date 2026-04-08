package com.networkguard.research.response

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.util.Log
import com.networkguard.research.R
import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.RiskAssessment
import com.networkguard.research.detection.model.RiskCategory
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.forensics.ForensicsSnapshot
import com.networkguard.research.response.model.ActionStatus
import com.networkguard.research.response.model.EscalationStep
import com.networkguard.research.response.model.KillSwitchConfig
import com.networkguard.research.response.model.ResponseAction
import com.networkguard.research.response.model.ResponseType
import com.networkguard.research.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Converts detection signals and risk assessments into concrete
 * protective actions.
 *
 * Response hierarchy:
 *
 *   Signal severity    │  Automatic action
 *   ──────────────────┼──────────────────────────────────
 *   INFO / LOW         │  Log only
 *   MEDIUM             │  Soft warn (notification)
 *   HIGH               │  Soft warn + suggest hard block
 *   CRITICAL           │  Hard block + evidence snapshot + escalation
 *
 *   Risk category      │  Automatic action
 *   ──────────────────┼──────────────────────────────────
 *   LOW / MODERATE     │  None
 *   ELEVATED           │  Summary notification
 *   HIGH               │  Urgent notification + suggest kill-switch
 *   CRITICAL           │  Auto kill-switch (if user opted in)
 *
 * All hard actions require either user opt-in or explicit confirmation,
 * EXCEPT evidence snapshots which are always captured silently for
 * later review.
 */
class ResponseEngine(
    private val context: Context,
    private val signalBus: SignalBus,
    private val scope: CoroutineScope,
    private val forensicsSnapshot: ForensicsSnapshot
) {
    companion object {
        private const val TAG = "ResponseEngine"
        private const val ALERT_CHANNEL_ID = "threat_alerts"
        private const val ALERT_NOTIFICATION_BASE_ID = 1000

        /** Cooldown between notifications for same signal type. */
        private const val NOTIFICATION_COOLDOWN_MS = 5 * 60 * 1000L
    }

    // ── State ───────────────────────────────────────────────────

    private val _killSwitch = MutableStateFlow(KillSwitchConfig())
    val killSwitch: StateFlow<KillSwitchConfig> = _killSwitch.asStateFlow()

    private val _actionHistory = MutableStateFlow<List<ResponseAction>>(emptyList())
    val actionHistory: StateFlow<List<ResponseAction>> = _actionHistory.asStateFlow()

    private val _pendingActions = MutableStateFlow<List<ResponseAction>>(emptyList())
    val pendingActions: StateFlow<List<ResponseAction>> = _pendingActions.asStateFlow()

    private val _autoKillSwitchEnabled = MutableStateFlow(false)
    val autoKillSwitchEnabled: StateFlow<Boolean> = _autoKillSwitchEnabled.asStateFlow()

    /** Dynamic runtime block additions. */
    private val _runtimeBlockedIps = MutableStateFlow<Set<String>>(emptySet())
    val runtimeBlockedIps: StateFlow<Set<String>> = _runtimeBlockedIps.asStateFlow()

    private val _runtimeBlockedDomains = MutableStateFlow<Set<String>>(emptySet())
    val runtimeBlockedDomains: StateFlow<Set<String>> = _runtimeBlockedDomains.asStateFlow()

    // Notification cooldown tracking
    private val lastNotificationByType = mutableMapOf<String, Long>()
    private var notificationCounter = ALERT_NOTIFICATION_BASE_ID

    private var signalJob: Job? = null

    // ── Lifecycle ───────────────────────────────────────────────

    fun start() {
        ensureNotificationChannel()
        signalJob = scope.launch { observeSignals() }
        Log.i(TAG, "Response engine started")
    }

    fun stop() {
        signalJob?.cancel()
        signalJob = null
        Log.i(TAG, "Response engine stopped")
    }

    // ── Configuration ───────────────────────────────────────────

    fun setAutoKillSwitch(enabled: Boolean) {
        _autoKillSwitchEnabled.value = enabled
        Log.i(TAG, "Auto kill-switch: $enabled")
    }

    // ── Signal observation ──────────────────────────────────────

    private suspend fun observeSignals() {
        signalBus.signals.collect { signal ->
            processSignal(signal)
        }
    }

    private suspend fun processSignal(signal: DetectionSignal) {
        when (signal.severity) {
            SignalSeverity.CRITICAL -> handleCritical(signal)
            SignalSeverity.HIGH -> handleHigh(signal)
            SignalSeverity.MEDIUM -> handleMedium(signal)
            else -> { /* INFO / LOW — log only */ }
        }
    }

    // ── Severity handlers ───────────────────────────────────────

    private suspend fun handleCritical(signal: DetectionSignal) {
        // 1. Always capture evidence
        val snapshotAction = ResponseAction(
            id = "snap_${signal.id}",
            type = ResponseType.EVIDENCE_SNAPSHOT,
            triggerSignalId = signal.id,
            description = "Evidence captured: ${signal.description}"
        )
        executeAction(snapshotAction)

        // 2. Hard block if IP/domain available
        val destIp = signal.metadata["destIp"]
        if (destIp != null) {
            val blockAction = ResponseAction(
                id = "block_${signal.id}",
                type = ResponseType.HARD_BLOCK_IP,
                triggerSignalId = signal.id,
                description = "Blocked $destIp (${signal.type})",
                metadata = mapOf("ip" to destIp)
            )
            executeAction(blockAction)
        }

        val domain = signal.metadata["domain"]
        if (domain != null) {
            val blockAction = ResponseAction(
                id = "block_domain_${signal.id}",
                type = ResponseType.HARD_BLOCK_DOMAIN,
                triggerSignalId = signal.id,
                description = "Blocked domain: $domain",
                metadata = mapOf("domain" to domain)
            )
            executeAction(blockAction)
        }

        // 3. Notify user
        sendThreatNotification(signal)

        // 4. Auto kill-switch if opted in
        if (_autoKillSwitchEnabled.value && !_killSwitch.value.active) {
            activateKillSwitch("Auto-activated: ${signal.description}")
        }

        // 5. Queue escalation guidance
        val escalation = ResponseAction(
            id = "escalate_${signal.id}",
            type = ResponseType.ESCALATION_GUIDE,
            triggerSignalId = signal.id,
            description = "Escalation recommended: ${signal.description}"
        )
        addPendingAction(escalation)
    }

    private suspend fun handleHigh(signal: DetectionSignal) {
        // Suggest blocking (user confirms)
        val destIp = signal.metadata["destIp"]
        if (destIp != null) {
            val suggestBlock = ResponseAction(
                id = "suggest_${signal.id}",
                type = ResponseType.HARD_BLOCK_IP,
                triggerSignalId = signal.id,
                description = "Suggest blocking $destIp: ${signal.description}",
                status = ActionStatus.PENDING,
                metadata = mapOf("ip" to destIp)
            )
            addPendingAction(suggestBlock)
        }

        sendThreatNotification(signal)
    }

    private fun handleMedium(signal: DetectionSignal) {
        // Soft warning notification only
        sendThreatNotification(signal)
    }

    // ── Action execution ────────────────────────────────────────

    private fun executeAction(action: ResponseAction) {
        val executed = when (action.type) {
            ResponseType.HARD_BLOCK_IP -> executeBlockIp(action)
            ResponseType.HARD_BLOCK_DOMAIN -> executeBlockDomain(action)
            ResponseType.KILL_SWITCH -> {
                activateKillSwitch(action.description)
                true
            }
            ResponseType.EVIDENCE_SNAPSHOT -> {
                val reason = action.description.ifBlank { "critical_signal" }
                scope.launch {
                    forensicsSnapshot.captureSnapshot(reason).fold(
                        onSuccess = { Log.i(TAG, "Evidence snapshot: ${it.absolutePath}") },
                        onFailure = { Log.e(TAG, "Evidence snapshot failed", it) }
                    )
                }
                true
            }
            ResponseType.SOFT_WARN -> {
                sendThreatNotification(null)
                true
            }
            ResponseType.ESCALATION_GUIDE -> true // queued for UI
        }

        val updated = action.copy(
            status = if (executed) ActionStatus.EXECUTED else ActionStatus.FAILED
        )
        addToHistory(updated)
    }

    /** User confirms a pending action. */
    fun confirmAction(actionId: String) {
        val pending = _pendingActions.value.find { it.id == actionId } ?: return
        _pendingActions.value = _pendingActions.value.filter { it.id != actionId }
        executeAction(pending)
    }

    /** User dismisses a pending action. */
    fun dismissAction(actionId: String) {
        val pending = _pendingActions.value.find { it.id == actionId } ?: return
        _pendingActions.value = _pendingActions.value.filter { it.id != actionId }
        addToHistory(pending.copy(status = ActionStatus.DISMISSED))
    }

    // ── IP/Domain blocking ──────────────────────────────────────

    private fun executeBlockIp(action: ResponseAction): Boolean {
        val ip = action.metadata["ip"] ?: return false
        _runtimeBlockedIps.value = _runtimeBlockedIps.value + ip
        Log.i(TAG, "Runtime blocked IP: $ip")
        return true
    }

    private fun executeBlockDomain(action: ResponseAction): Boolean {
        val domain = action.metadata["domain"] ?: return false
        _runtimeBlockedDomains.value = _runtimeBlockedDomains.value + domain
        Log.i(TAG, "Runtime blocked domain: $domain")
        return true
    }

    /** Manually block an IP (user action from UI). */
    fun manualBlockIp(ip: String, reason: String = "User-initiated") {
        _runtimeBlockedIps.value = _runtimeBlockedIps.value + ip
        addToHistory(
            ResponseAction(
                id = "manual_block_$ip",
                type = ResponseType.HARD_BLOCK_IP,
                triggerSignalId = "",
                description = "Manual block: $ip — $reason",
                status = ActionStatus.EXECUTED,
                metadata = mapOf("ip" to ip)
            )
        )
    }

    /** Unblock a runtime-blocked IP. */
    fun unblockIp(ip: String) {
        _runtimeBlockedIps.value = _runtimeBlockedIps.value - ip
        Log.i(TAG, "Unblocked IP: $ip")
    }

    // ── Kill switch ─────────────────────────────────────────────

    fun activateKillSwitch(reason: String) {
        _killSwitch.value = KillSwitchConfig(
            active = true,
            activatedAt = System.currentTimeMillis(),
            reason = reason
        )
        Log.w(TAG, "KILL SWITCH ACTIVATED: $reason")

        addToHistory(
            ResponseAction(
                id = "killswitch_${System.currentTimeMillis()}",
                type = ResponseType.KILL_SWITCH,
                triggerSignalId = "",
                description = "Kill switch activated: $reason",
                status = ActionStatus.EXECUTED
            )
        )
    }

    fun deactivateKillSwitch() {
        _killSwitch.value = KillSwitchConfig(active = false)
        Log.i(TAG, "Kill switch deactivated")
    }

    fun isKillSwitchActive(): Boolean = _killSwitch.value.active

    // ── Escalation guidance ─────────────────────────────────────

    fun getEscalationSteps(): List<EscalationStep> = listOf(
        EscalationStep(
            order = 1,
            title = "Enable Airplane Mode",
            description = "Immediately disconnect from all networks to stop " +
                "active data exfiltration. Use Wi-Fi only if needed for " +
                "contacting security experts."
        ),
        EscalationStep(
            order = 2,
            title = "Reboot Device",
            description = "Power off and restart. This disrupts non-persistent " +
                "implants that live only in memory. Reduces dwell time."
        ),
        EscalationStep(
            order = 3,
            title = "Export Forensic Snapshot",
            description = "Use the Export function to save evidence before " +
                "any further action. This preserves connection logs and " +
                "system state for analysis.",
            actionUrl = "graphburn://export_forensics"
        ),
        EscalationStep(
            order = 4,
            title = "Run Desktop Deep Scan",
            description = "Connect to desktop Pegasus Detector via USB and " +
                "run a full ADB-based forensic scan for filesystem indicators.",
            actionUrl = "https://github.com/your-repo/pegasus_detector"
        ),
        EscalationStep(
            order = 5,
            title = "Contact Security Experts",
            description = "If you believe you are targeted by state-sponsored " +
                "spyware, contact these organizations:",
            actionUrl = "https://www.accessnow.org/help"
        ),
        EscalationStep(
            order = 6,
            title = "Access Now Digital Security Helpline",
            description = "Free, confidential support for civil society, " +
                "journalists, and activists.",
            actionUrl = "https://www.accessnow.org/help"
        ),
        EscalationStep(
            order = 7,
            title = "Citizen Lab / Amnesty Tech",
            description = "Report potential targeting for research purposes. " +
                "Your report may help protect others.",
            actionUrl = "https://citizenlab.ca/category/research/"
        ),
        EscalationStep(
            order = 8,
            title = "Consider Device Replacement",
            description = "For high-confidence compromise indicators, the safest " +
                "action is a factory reset or device replacement. Back up " +
                "essential data first (not a full device backup, which " +
                "could restore the implant)."
        )
    )

    // ── Risk assessment response ────────────────────────────────

    /**
     * Called when risk assessment changes. Triggers category-level responses.
     */
    fun onRiskAssessmentChanged(assessment: RiskAssessment) {
        when (assessment.category) {
            RiskCategory.CRITICAL -> {
                if (_autoKillSwitchEnabled.value && !_killSwitch.value.active) {
                    activateKillSwitch("Risk level CRITICAL: ${assessment.overallScore}")
                }
                sendRiskNotification(assessment)
            }
            RiskCategory.HIGH -> sendRiskNotification(assessment)
            RiskCategory.ELEVATED -> sendRiskNotification(assessment)
            else -> { /* no notification for LOW / MODERATE */ }
        }
    }

    // ── Notifications ───────────────────────────────────────────

    private fun ensureNotificationChannel() {
        val nm = context.getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(ALERT_CHANNEL_ID) != null) return
        nm.createNotificationChannel(
            NotificationChannel(
                ALERT_CHANNEL_ID,
                "GraphBurn alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts for detected threats and anomalies"
                enableVibration(true)
            }
        )
    }

    private fun sendThreatNotification(signal: DetectionSignal?) {
        if (signal != null) {
            val now = System.currentTimeMillis()
            val lastTime = lastNotificationByType[signal.type] ?: 0L
            if (now - lastTime < NOTIFICATION_COOLDOWN_MS) return
            lastNotificationByType[signal.type] = now
        }

        val title = when (signal?.severity) {
            SignalSeverity.CRITICAL -> "⚠️ Critical Threat Detected"
            SignalSeverity.HIGH -> "🔴 High Severity Alert"
            SignalSeverity.MEDIUM -> "🟡 Security Warning"
            else -> "GraphBurn alert"
        }
        val text = signal?.description ?: "Review alerts in GraphBurn"

        postNotification(title, text)
    }

    private fun sendRiskNotification(assessment: RiskAssessment) {
        val title = when (assessment.category) {
            RiskCategory.CRITICAL -> "⚠️ CRITICAL Risk Level"
            RiskCategory.HIGH -> "🔴 HIGH Risk Level"
            RiskCategory.ELEVATED -> "🟡 Elevated Risk"
            else -> return
        }
        val text = "Risk score: ${assessment.overallScore.toInt()}/100 — " +
            "${assessment.activeSignals.size} active signals"

        postNotification(title, text)
    }

    private fun postNotification(title: String, text: String) {
        val nm = context.getSystemService(NotificationManager::class.java)

        val pi = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra("nav_target", "alerts")
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notification = android.app.Notification.Builder(context, ALERT_CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()

        nm.notify(notificationCounter++, notification)
    }

    // ── History management ──────────────────────────────────────

    private fun addToHistory(action: ResponseAction) {
        val history = _actionHistory.value.toMutableList()
        history.add(0, action)  // newest first
        if (history.size > 200) history.subList(200, history.size).clear()
        _actionHistory.value = history
    }

    private fun addPendingAction(action: ResponseAction) {
        _pendingActions.value = _pendingActions.value + action
    }
}
