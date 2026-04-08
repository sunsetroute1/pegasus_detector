package com.networkguard.research

import android.app.Application
import android.content.Intent
import com.networkguard.research.audit.DeviceAuditor
import com.networkguard.research.baseline.BehaviorBaseline
import com.networkguard.research.data.BlocklistRepository
import com.networkguard.research.detection.DetectionOrchestrator
import com.networkguard.research.detection.rules.BeaconDetectionRule
import com.networkguard.research.detection.rules.IdleActivityRule
import com.networkguard.research.detection.rules.PostNotifBurstRule
import com.networkguard.research.detection.rules.SensorNoUiRule
import com.networkguard.research.forensics.ForensicsSnapshot
import com.networkguard.research.monitor.NetworkMonitor
import com.networkguard.research.monitor.SensorMonitor
import com.networkguard.research.monitor.SystemEventMonitor
import com.networkguard.research.bridge.AdbBridgeService
import com.networkguard.research.response.ResponseEngine
import com.networkguard.research.threat.ThreatIntelManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * Application-level wiring — creates and connects all subsystems.
 *
 * Component graph:
 *
 *   BlocklistRepository ──┐
 *   ThreatIntelManager ───┤
 *                         ├──▶ VPN Service (blocklists)
 *                         │
 *   DetectionOrchestrator─┤──▶ SignalBus ◀── NetworkMonitor
 *     ├─ CorrelationEngine│              ◀── SensorMonitor
 *     ├─ RiskScorer       │              ◀── SystemEventMonitor
 *     └─ Rules            │              ◀── DeviceAuditor
 *                         │
 *   BehaviorBaseline ─────┤──▶ SignalBus (observes + emits drift)
 *   ResponseEngine ─────┤──▶ SignalBus (observes + acts)
 *   ForensicsSnapshot ────┘──▶ reads all state for export
 */
class NetworkGuardApp : Application() {

    /** Process start time for bridge uptime reporting. */
    var startedAt: Long = 0L
        private set

    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Preferred full-tunnel mode for the next VPN start (Settings); OR with dashboard toggle. */
    val vpnUseFullTunnel = MutableStateFlow(false)

    // ── Data ────────────────────────────────────────────────────
    lateinit var blocklistRepository: BlocklistRepository
        private set

    // ── Detection core ──────────────────────────────────────────
    lateinit var detectionOrchestrator: DetectionOrchestrator
        private set

    // ── Monitors ────────────────────────────────────────────────
    lateinit var networkMonitor: NetworkMonitor
        private set
    lateinit var sensorMonitor: SensorMonitor
        private set
    lateinit var systemEventMonitor: SystemEventMonitor
        private set

    // ── Audit ───────────────────────────────────────────────────
    lateinit var deviceAuditor: DeviceAuditor
        private set

    // ── Threat intel ────────────────────────────────────────────
    lateinit var threatIntelManager: ThreatIntelManager
        private set

    // ── Baseline ────────────────────────────────────────────────
    lateinit var behaviorBaseline: BehaviorBaseline
        private set

    // ── Response ────────────────────────────────────────────────
    lateinit var responseEngine: ResponseEngine
        private set

    // ── Forensics ───────────────────────────────────────────────
    lateinit var forensicsSnapshot: ForensicsSnapshot
        private set

    override fun onCreate() {
        super.onCreate()
        startedAt = System.currentTimeMillis()

        // 1. Data layer
        blocklistRepository = BlocklistRepository(this)
        appScope.launch { blocklistRepository.loadAll() }

        // 2. Detection orchestrator
        detectionOrchestrator = DetectionOrchestrator(this, appScope)
        val bus = detectionOrchestrator.signalBus

        // 3. Threat intelligence
        threatIntelManager = ThreatIntelManager(this, bus)
        appScope.launch { threatIntelManager.initialize() }

        // 4. Monitors
        networkMonitor = NetworkMonitor(bus, appScope)
        sensorMonitor = SensorMonitor(this, bus, appScope)
        systemEventMonitor = SystemEventMonitor(this, bus, appScope)

        // 5. Audit
        deviceAuditor = DeviceAuditor(this, bus)

        // 6. Behavior baseline
        behaviorBaseline = BehaviorBaseline(this, bus, appScope)
        appScope.launch {
            behaviorBaseline.initialize()
            behaviorBaseline.start()
        }

        // 7–8. Forensics + response (snapshot required for evidence capture)
        forensicsSnapshot = ForensicsSnapshot(this)
        responseEngine = ResponseEngine(this, bus, appScope, forensicsSnapshot)

        // 9. Correlation rules
        detectionOrchestrator.registerRules(
            BeaconDetectionRule(),
            PostNotifBurstRule(),
            SensorNoUiRule(),
            IdleActivityRule()
        )

        // 10. Blocklist → NetworkMonitor (+ runtime blocks from ResponseEngine)
        appScope.launch {
            blocklistRepository.blockedIps.collect { syncNetworkMonitorBlocklists() }
        }
        appScope.launch {
            blocklistRepository.blockedDomains.collect { syncNetworkMonitorBlocklists() }
        }
        appScope.launch {
            responseEngine.runtimeBlockedIps.collect { syncNetworkMonitorBlocklists() }
        }
        appScope.launch {
            responseEngine.runtimeBlockedDomains.collect { syncNetworkMonitorBlocklists() }
        }

        // 11. Start monitors + engines
        systemEventMonitor.start()
        sensorMonitor.start()
        sensorMonitor.startActiveWatching()
        responseEngine.start()
        detectionOrchestrator.start()

        appScope.launch {
            detectionOrchestrator.riskAssessment.collect { assessment ->
                responseEngine.onRiskAssessmentChanged(assessment)
            }
        }

        // 12. Initial audit
        appScope.launch { deviceAuditor.runFullAudit() }

        // 13. Local TCP ADB bridge (desktop JSON control plane)
        try {
            startService(Intent(this, AdbBridgeService::class.java))
        } catch (e: Exception) {
            android.util.Log.w("NetworkGuardApp", "Could not start AdbBridgeService", e)
        }
    }

    internal fun syncNetworkMonitorBlocklists() {
        networkMonitor.updateBlocklists(
            blocklistRepository.blockedIps.value + responseEngine.runtimeBlockedIps.value,
            blocklistRepository.blockedDomains.value + responseEngine.runtimeBlockedDomains.value
        )
    }
}
