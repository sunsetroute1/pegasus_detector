package com.networkguard.research.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.networkguard.research.NetworkGuardApp
import com.networkguard.research.audit.model.AuditReport
import com.networkguard.research.baseline.model.DeviceProfile
import com.networkguard.research.baseline.model.DriftResult
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.RiskAssessment
import com.networkguard.research.response.model.KillSwitchConfig
import com.networkguard.research.response.model.ResponseAction
import com.networkguard.research.threat.ThreatIntelManager
import com.networkguard.research.threat.model.ThreatFeed
import com.networkguard.research.vpn.GuardVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.io.File

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as NetworkGuardApp
    private val repo = app.blocklistRepository

    // ── Navigation ──────────────────────────────────────────────

    enum class Screen { DASHBOARD, ALERTS, AUDIT, SETTINGS }

    private val _currentScreen = MutableStateFlow(Screen.DASHBOARD)
    val currentScreen: StateFlow<Screen> = _currentScreen.asStateFlow()
    fun navigateTo(screen: Screen) {
        _currentScreen.value = screen
    }

    // ── VPN state ───────────────────────────────────────────────

    val vpnRunning: StateFlow<Boolean> = GuardVpnService.isRunning
    val vpnMode: StateFlow<GuardVpnService.TunnelMode> = GuardVpnService.mode

    /** "simple" | "full" for Settings segmented control. */
    val settingsVpnMode: StateFlow<String> = combine(
        GuardVpnService.isRunning,
        GuardVpnService.mode,
        app.vpnUseFullTunnel
    ) { running, mode, preferFull ->
        when {
            running && mode == GuardVpnService.TunnelMode.FULL -> "full"
            running -> "simple"
            preferFull -> "full"
            else -> "simple"
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), "simple")

    val killSwitchEnabled: StateFlow<Boolean> =
        app.responseEngine.killSwitch
            .map { it.active }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    val autoKillSwitch: StateFlow<Boolean> =
        app.responseEngine.autoKillSwitchEnabled
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    val lastFeedUpdate: StateFlow<Long> =
        app.threatIntelManager.lastUpdateMs
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0L)

    private val _snapshotFiles = MutableStateFlow<List<File>>(emptyList())
    val snapshotFiles: StateFlow<List<File>> = _snapshotFiles.asStateFlow()

    private val _isAuditing = MutableStateFlow(false)
    val isAuditing: StateFlow<Boolean> = _isAuditing.asStateFlow()

    // ── Risk assessment ─────────────────────────────────────────

    val riskAssessment: StateFlow<RiskAssessment> =
        app.detectionOrchestrator.riskAssessment
            .stateIn(
                viewModelScope,
                SharingStarted.WhileSubscribed(5_000),
                RiskAssessment.EMPTY
            )

    // ── Signals / alerts ────────────────────────────────────────

    val recentSignals: StateFlow<List<DetectionSignal>> =
        app.detectionOrchestrator.recentSignals
            .stateIn(
                viewModelScope,
                SharingStarted.WhileSubscribed(5_000),
                emptyList()
            )

    // ── Blocklist ───────────────────────────────────────────────

    val ruleCount: StateFlow<Int> = repo.ruleCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val blocklistSize: StateFlow<Int> = ruleCount

    val lastUpdateEpoch: StateFlow<Long> = repo.lastUpdateEpoch
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0L)

    // ── Audit ───────────────────────────────────────────────────

    val auditReport: StateFlow<AuditReport> = app.deviceAuditor.report
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            AuditReport.EMPTY
        )

    // ── Threat intel ────────────────────────────────────────────

    val threatFeeds: StateFlow<List<ThreatFeed>> = app.threatIntelManager.feeds
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val threatFeedCount: StateFlow<Int> =
        threatFeeds
            .map { it.size }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val threatIndicatorCount: StateFlow<Int> = app.threatIntelManager.indicatorCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val threatUpdateStatus: StateFlow<ThreatIntelManager.UpdateStatus> =
        app.threatIntelManager.updateStatus
            .stateIn(
                viewModelScope,
                SharingStarted.WhileSubscribed(5_000),
                ThreatIntelManager.UpdateStatus.Idle
            )

    // ── Baseline ────────────────────────────────────────────────

    val deviceProfile: StateFlow<DeviceProfile> = app.behaviorBaseline.profileState
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            DeviceProfile()
        )

    val baselineMaturity: StateFlow<Float> =
        deviceProfile
            .map { app.behaviorBaseline.maturityPercent() / 100f }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0f)

    val baselineDrifts: StateFlow<List<DriftResult>> = app.behaviorBaseline.recentDrifts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    // ── Response ────────────────────────────────────────────────

    val killSwitch: StateFlow<KillSwitchConfig> = app.responseEngine.killSwitch
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            KillSwitchConfig()
        )

    val pendingActions: StateFlow<List<ResponseAction>> = app.responseEngine.pendingActions
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val actionHistory: StateFlow<List<ResponseAction>> = app.responseEngine.actionHistory
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    // ── Network monitor stats ───────────────────────────────────

    val totalConnections: StateFlow<Long> = app.networkMonitor.totalConnections
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0L)

    val blockedConnections: StateFlow<Long> = app.networkMonitor.blockedConnections
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0L)

    // ── Toast / feedback ────────────────────────────────────────

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()
    fun clearToast() {
        _toastMessage.value = null
    }

    private val _urlLoading = MutableStateFlow(false)
    val urlLoading: StateFlow<Boolean> = _urlLoading.asStateFlow()

    // ── Actions ─────────────────────────────────────────────────

    fun importFromUri(uri: Uri) {
        viewModelScope.launch {
            repo.importFromUri(uri).fold(
                onSuccess = { _toastMessage.value = "Imported — $it rules active" },
                onFailure = { _toastMessage.value = "Import failed: ${it.message}" }
            )
        }
    }

    fun importFromUrl(url: String) {
        if (url.isBlank()) {
            _toastMessage.value = "URL is empty"
            return
        }
        viewModelScope.launch {
            _urlLoading.value = true
            repo.importFromUrl(url.trim()).fold(
                onSuccess = { _toastMessage.value = "Fetched — $it rules active" },
                onFailure = { _toastMessage.value = "Fetch failed: ${it.message}" }
            )
            _urlLoading.value = false
        }
    }

    fun runAudit() {
        viewModelScope.launch {
            _isAuditing.value = true
            try {
                app.deviceAuditor.runFullAudit()
                _toastMessage.value = "Audit complete"
            } finally {
                _isAuditing.value = false
            }
        }
    }

    fun refreshSnapshotFiles() {
        _snapshotFiles.value =
            app.forensicsSnapshot.listSnapshots().map { File(it.path) }
    }

    fun setVpnMode(mode: String) {
        app.vpnUseFullTunnel.value = (mode == "full")
    }

    fun importBlocklist(uri: Uri) {
        importFromUri(uri)
    }

    fun importBlocklistFromUrl(url: String) {
        importFromUrl(url)
    }

    fun refreshThreatFeeds() {
        fetchAllFeeds()
    }

    fun takeSnapshot() {
        viewModelScope.launch {
            app.forensicsSnapshot.captureSnapshot("settings").fold(
                onSuccess = {
                    refreshSnapshotFiles()
                    _toastMessage.value = "Snapshot saved: ${it.name}"
                },
                onFailure = { _toastMessage.value = "Snapshot failed: ${it.message}" }
            )
        }
    }

    fun deleteSnapshot(file: File) {
        if (file.delete()) {
            refreshSnapshotFiles()
            _toastMessage.value = "Deleted ${file.name}"
        } else {
            _toastMessage.value = "Could not delete ${file.name}"
        }
    }

    fun setAutoKillSwitch(enabled: Boolean) {
        app.responseEngine.setAutoKillSwitch(enabled)
    }

    fun removeThreatFeed(feedId: String) {
        viewModelScope.launch {
            app.threatIntelManager.removeFeed(feedId)
        }
    }

    fun addThreatFeed(url: String) {
        val trimmed = url.trim()
        if (trimmed.isBlank() || !trimmed.startsWith("http")) return
        viewModelScope.launch {
            val feed = ThreatFeed(
                id = "user_${System.currentTimeMillis()}",
                name = trimmed.take(48),
                url = trimmed,
                enabled = true,
                attribution = "User"
            )
            app.threatIntelManager.addOrUpdateFeed(feed)
            _toastMessage.value = "Feed added"
        }
    }

    fun fetchThreatFeed(feedId: String) {
        viewModelScope.launch {
            app.threatIntelManager.fetchFeed(feedId).fold(
                onSuccess = { _toastMessage.value = "Feed updated: $it indicators" },
                onFailure = { _toastMessage.value = "Feed fetch failed: ${it.message}" }
            )
        }
    }

    fun fetchAllFeeds() {
        viewModelScope.launch {
            val results = app.threatIntelManager.fetchAllEnabled()
            val total = results.values.mapNotNull { it.getOrNull() }.sum()
            _toastMessage.value = "Feeds updated: $total total indicators"
        }
    }

    fun captureForensicSnapshot() {
        viewModelScope.launch {
            app.forensicsSnapshot.captureSnapshot("user_initiated").fold(
                onSuccess = { _toastMessage.value = "Snapshot saved: ${it.name}" },
                onFailure = { _toastMessage.value = "Snapshot failed: ${it.message}" }
            )
        }
    }

    fun getSnapshotFiles(): List<com.networkguard.research.forensics.ForensicsSnapshot.SnapshotInfo> {
        return app.forensicsSnapshot.listSnapshots()
    }

    fun getSnapshotFile(filename: String): File? {
        return app.forensicsSnapshot.getSnapshotFile(filename)
    }

    fun confirmResponseAction(actionId: String) {
        app.responseEngine.confirmAction(actionId)
    }

    fun dismissResponseAction(actionId: String) {
        app.responseEngine.dismissAction(actionId)
    }

    fun toggleKillSwitch(activate: Boolean) {
        if (activate) {
            app.responseEngine.activateKillSwitch("User-activated")
        } else {
            app.responseEngine.deactivateKillSwitch()
        }
    }

    fun resetBaseline() {
        viewModelScope.launch {
            app.behaviorBaseline.resetBaseline()
            _toastMessage.value = "Baseline reset — learning from scratch"
        }
    }

    fun baselineMaturityPercent(): Int = app.behaviorBaseline.maturityPercent()

    // ── Factory ─────────────────────────────────────────────────

    class Factory(private val app: Application) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return MainViewModel(app) as T
        }
    }
}
