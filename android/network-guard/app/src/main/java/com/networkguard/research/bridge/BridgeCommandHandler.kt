package com.networkguard.research.bridge

import android.content.Context
import android.util.Base64
import android.util.Log
import com.networkguard.research.NetworkGuardApp
import com.networkguard.research.audit.model.AuditStatus
import com.networkguard.research.vpn.GuardVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

/**
 * Processes incoming [BridgeRequest]s by dispatching to the appropriate
 * subsystem and building JSON responses.
 */
class BridgeCommandHandler(
    private val context: Context,
    @Suppress("unused") private val scope: CoroutineScope
) {
    private val app get() = context.applicationContext as NetworkGuardApp

    private val tag = "BridgeHandler"

    suspend fun handle(request: BridgeRequest): BridgeResponse {
        val cmd = BridgeCommand.fromString(request.cmd)
            ?: return BridgeResponse.error(request, "Unknown command: ${request.cmd}")

        return try {
            when (cmd) {
                BridgeCommand.PING -> handlePing(request)
                BridgeCommand.GET_STATUS -> handleGetStatus(request)
                BridgeCommand.GET_SIGNALS -> handleGetSignals(request)
                BridgeCommand.GET_AUDIT -> handleGetAudit(request)
                BridgeCommand.TRIGGER_AUDIT -> handleTriggerAudit(request)
                BridgeCommand.TRIGGER_SNAPSHOT -> handleTriggerSnapshot(request)
                BridgeCommand.GET_SNAPSHOT_LIST -> handleGetSnapshotList(request)
                BridgeCommand.PULL_SNAPSHOT -> handlePullSnapshot(request)
                BridgeCommand.PUSH_BLOCKLIST -> handlePushBlocklist(request)
                BridgeCommand.GET_BLOCKLIST_STATS -> handleBlocklistStats(request)
                BridgeCommand.SET_KILL_SWITCH -> handleSetKillSwitch(request)
                BridgeCommand.SET_VPN_MODE -> handleSetVpnMode(request)
                BridgeCommand.GET_BASELINE -> handleGetBaseline(request)
                BridgeCommand.RESET_BASELINE -> handleResetBaseline(request)
                BridgeCommand.REFRESH_FEEDS -> handleRefreshFeeds(request)
                BridgeCommand.SUBSCRIBE -> handleSubscribe(request)
                BridgeCommand.UNSUBSCRIBE -> handleUnsubscribe(request)
            }
        } catch (e: Exception) {
            Log.e(tag, "Command ${cmd.name} failed", e)
            BridgeResponse.error(request, "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun handlePing(req: BridgeRequest) = BridgeResponse.ok(
        req,
        buildJsonData(
            "pong" to true,
            "version" to BridgeProtocol.APP_VERSION,
            "protocol" to BridgeProtocol.VERSION,
            "uptime" to (System.currentTimeMillis() - app.startedAt)
        )
    )

    private fun handleGetStatus(req: BridgeRequest): BridgeResponse {
        val orchestrator = app.detectionOrchestrator
        val responseEngine = app.responseEngine
        val risk = orchestrator.riskAssessment.value

        return BridgeResponse.ok(
            req,
            buildJsonData(
                "vpnRunning" to GuardVpnService.isRunning.value,
                "vpnMode" to GuardVpnService.mode.value.name.lowercase(),
                "riskCategory" to risk.category.name,
                "riskScore" to risk.overallScore,
                "killSwitchActive" to responseEngine.killSwitch.value.active,
                "signalCount" to orchestrator.recentSignals.value.size,
                "uptime" to (System.currentTimeMillis() - app.startedAt)
            )
        )
    }

    private fun handleGetSignals(req: BridgeRequest): BridgeResponse {
        val since = req.params["since"]?.toLongOrNull() ?: 0L
        val limit = req.params["limit"]?.toIntOrNull()?.coerceIn(1, 500) ?: 100
        val signals = app.detectionOrchestrator.recentSignals.value
            .filter { it.timestamp >= since }
            .takeLast(limit)

        val jsonSignals = buildJsonArray {
            signals.forEach { sig ->
                add(
                    buildJsonObject {
                        put("id", sig.id)
                        put("type", sig.type)
                        put("severity", sig.severity.name)
                        put("source", sig.source.name)
                        put("timestamp", sig.timestamp)
                        put("description", sig.description)
                        put("confidence", sig.confidence)
                        sig.metadata.forEach { (k, v) -> put("meta_$k", v) }
                    }
                )
            }
        }
        return BridgeResponse.ok(
            req,
            buildJsonData(
                "count" to signals.size,
                "signals" to jsonSignals
            )
        )
    }

    private fun handleGetAudit(req: BridgeRequest): BridgeResponse {
        val result = app.deviceAuditor.report.value

        val checks = buildJsonArray {
            result.checks.forEach { c ->
                add(
                    buildJsonObject {
                        put("id", c.id)
                        put("title", c.title)
                        put("category", c.category.name)
                        put("status", c.status.name)
                        put("description", c.description)
                        put("recommendation", c.recommendation)
                    }
                )
            }
        }
        return BridgeResponse.ok(
            req,
            buildJsonData(
                "overallScore" to result.overallScore,
                "timestamp" to result.timestamp,
                "checkCount" to result.checks.size,
                "passCount" to result.checks.count { it.status == AuditStatus.PASS },
                "warnCount" to result.checks.count { it.status == AuditStatus.WARN },
                "failCount" to result.checks.count { it.status == AuditStatus.FAIL },
                "checks" to checks
            )
        )
    }

    private suspend fun handleTriggerAudit(req: BridgeRequest): BridgeResponse {
        app.deviceAuditor.runFullAudit()
        return handleGetAudit(req)
    }

    private suspend fun handleTriggerSnapshot(req: BridgeRequest): BridgeResponse {
        return app.forensicsSnapshot.captureSnapshot("adb-bridge").fold(
            onSuccess = { file ->
                BridgeResponse.ok(
                    req,
                    buildJsonData(
                        "filename" to file.name,
                        "size" to file.length(),
                        "path" to file.absolutePath
                    )
                )
            },
            onFailure = { e ->
                BridgeResponse.error(req, e.message ?: "snapshot failed")
            }
        )
    }

    private fun handleGetSnapshotList(req: BridgeRequest): BridgeResponse {
        val infos = app.forensicsSnapshot.listSnapshots()
        val listJson = buildJsonArray {
            infos.forEach { info ->
                add(
                    buildJsonObject {
                        put("filename", info.filename)
                        put("size", info.sizeBytes)
                        put("created", info.createdMs)
                    }
                )
            }
        }
        return BridgeResponse.ok(
            req,
            buildJsonData(
                "count" to infos.size,
                "snapshots" to listJson
            )
        )
    }

    private fun handlePullSnapshot(req: BridgeRequest): BridgeResponse {
        val filename = req.params["filename"]
            ?: return BridgeResponse.error(req, "Missing param: filename")

        val safeName = filename.replace(Regex("[^a-zA-Z0-9._-]"), "")
        val file = app.forensicsSnapshot.getSnapshotFile(safeName)
            ?: return BridgeResponse.error(req, "Snapshot not found: $safeName")

        if (!file.isFile) {
            return BridgeResponse.error(req, "Snapshot not found: $safeName")
        }

        if (file.length() > 50 * 1024 * 1024) {
            return BridgeResponse.error(req, "Snapshot too large for transfer (>50MB)")
        }

        val bytes = file.readBytes()
        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)

        return BridgeResponse.ok(
            req,
            buildJsonData(
                "filename" to safeName,
                "size" to bytes.size,
                "encoding" to "base64",
                "data" to b64
            )
        )
    }

    private suspend fun handlePushBlocklist(req: BridgeRequest): BridgeResponse {
        val domainsRaw = req.params["domains"]
            ?: return BridgeResponse.error(req, "Missing param: domains (comma-separated)")

        val domains = domainsRaw.split(",").map { it.trim() }.filter { it.isNotBlank() }
        if (domains.isEmpty()) {
            return BridgeResponse.error(req, "No valid domains provided")
        }

        val added = app.blocklistRepository.addDomainsFromBridge(domains)
        app.syncNetworkMonitorBlocklists()

        return BridgeResponse.ok(
            req,
            buildJsonData(
                "requested" to domains.size,
                "added" to added,
                "totalBlocklist" to app.blocklistRepository.ruleCount.value
            )
        )
    }

    private fun handleBlocklistStats(req: BridgeRequest) = BridgeResponse.ok(
        req,
        buildJsonData(
            "size" to app.blocklistRepository.ruleCount.value,
            "lastUpdate" to app.blocklistRepository.lastUpdateEpoch.value
        )
    )

    private fun handleSetKillSwitch(req: BridgeRequest): BridgeResponse {
        val enabled = req.params["enabled"]?.toBooleanStrictOrNull()
            ?: return BridgeResponse.error(req, "Missing param: enabled (true/false)")

        if (enabled) {
            app.responseEngine.activateKillSwitch("ADB bridge")
        } else {
            app.responseEngine.deactivateKillSwitch()
        }

        return BridgeResponse.ok(
            req,
            buildJsonData(
                "killSwitchActive" to app.responseEngine.killSwitch.value.active
            )
        )
    }

    private fun handleSetVpnMode(req: BridgeRequest): BridgeResponse {
        val mode = req.params["mode"] ?: return BridgeResponse.error(req, "Missing param: mode")
        if (mode !in listOf("simple", "full")) {
            return BridgeResponse.error(req, "Invalid mode: $mode (use simple/full)")
        }
        app.vpnUseFullTunnel.value = (mode == "full")
        return BridgeResponse.ok(req, buildJsonData("vpnMode" to mode))
    }

    private fun handleGetBaseline(req: BridgeRequest): BridgeResponse {
        val profile = app.behaviorBaseline.profileState.value
        return BridgeResponse.ok(
            req,
            buildJsonData(
                "maturityPercent" to app.behaviorBaseline.maturityPercent(),
                "knownDestinations" to profile.knownDestinations.size,
                "totalObservations" to profile.totalObservations,
                "profileMature" to profile.isMature
            )
        )
    }

    private suspend fun handleResetBaseline(req: BridgeRequest): BridgeResponse {
        app.behaviorBaseline.resetBaseline()
        return BridgeResponse.ok(req, buildJsonData("reset" to true))
    }

    private suspend fun handleRefreshFeeds(req: BridgeRequest): BridgeResponse {
        val results = app.threatIntelManager.fetchAllEnabled()
        val totalFetched = results.values.mapNotNull { it.getOrNull() }.sum()
        return BridgeResponse.ok(
            req,
            buildJsonData(
                "feedsRefreshed" to results.size,
                "indicatorsFetchedApprox" to totalFetched,
                "totalIndicators" to app.threatIntelManager.indicatorCount.value
            )
        )
    }

    private fun handleSubscribe(req: BridgeRequest) = BridgeResponse.ok(
        req,
        buildJsonData("subscribed" to true)
    )

    private fun handleUnsubscribe(req: BridgeRequest) = BridgeResponse.ok(
        req,
        buildJsonData("subscribed" to false)
    )
}
