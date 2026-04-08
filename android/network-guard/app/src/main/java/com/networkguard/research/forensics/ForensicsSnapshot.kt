package com.networkguard.research.forensics

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import android.util.Log
import com.networkguard.research.NetworkGuardApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Captures a point-in-time forensic snapshot of the device state
 * and detection engine findings.
 *
 * The snapshot is exported as a ZIP containing:
 *   - summary.json         — human + machine readable overview
 *   - signals.json         — all recent detection signals
 *   - risk_assessment.json — current risk scoring with explanations
 *   - device_info.json     — hardware, OS, patch level
 *   - network_state.json   — active connections, interfaces
 *   - audit_report.json    — latest device audit results
 *   - timeline.txt         — human-readable event timeline
 *
 * Privacy: NO traffic content, NO personal data, NO contact info.
 * Only detection metadata, system configuration, and connection
 * metadata (IPs/ports, never payloads).
 *
 * Use cases:
 *   - Evidence preservation after threat detection
 *   - Sharing with security researchers (Citizen Lab, Amnesty)
 *   - Input to desktop Pegasus Detector for deeper analysis
 */
class ForensicsSnapshot(
    private val context: Context
) {
    companion object {
        private const val TAG = "ForensicsSnapshot"
        private const val SNAPSHOT_DIR = "forensic_snapshots"
        private const val MAX_SNAPSHOTS = 10
    }

    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

    /**
     * Capture a full snapshot. Returns the File path of the ZIP.
     */
    suspend fun captureSnapshot(
        reason: String = "manual"
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            val app = context.applicationContext as NetworkGuardApp
            val timestamp = SimpleDateFormat(
                "yyyyMMdd_HHmmss", Locale.US
            ).format(Date())
            val filename = "snapshot_${timestamp}.zip"

            val snapshotDir = File(context.filesDir, SNAPSHOT_DIR)
            snapshotDir.mkdirs()
            cleanOldSnapshots(snapshotDir)

            val zipFile = File(snapshotDir, filename)
            ZipOutputStream(FileOutputStream(zipFile)).use { zos ->

                // 1. Summary
                addJsonEntry(
                    zos, "summary.json",
                    buildSummary(reason, timestamp, app)
                )

                // 2. Detection signals
                addJsonEntry(
                    zos, "signals.json",
                    buildSignalsReport(app)
                )

                // 3. Risk assessment
                addJsonEntry(
                    zos, "risk_assessment.json",
                    buildRiskReport(app)
                )

                // 4. Device info
                addJsonEntry(
                    zos, "device_info.json",
                    buildDeviceInfo()
                )

                // 5. Network state
                addJsonEntry(
                    zos, "network_state.json",
                    buildNetworkState()
                )

                // 6. Audit report
                addJsonEntry(
                    zos, "audit_report.json",
                    buildAuditReport(app)
                )

                // 7. Human-readable timeline
                addTextEntry(
                    zos, "timeline.txt",
                    buildTimeline(app)
                )

                // 8. Baseline drift info
                addJsonEntry(
                    zos, "baseline_drift.json",
                    buildBaselineDrift(app)
                )
            }

            Log.i(TAG, "Snapshot captured: ${zipFile.absolutePath}")
            Result.success(zipFile)
        } catch (e: Exception) {
            Log.e(TAG, "Snapshot failed", e)
            Result.failure(e)
        }
    }

    /**
     * List available snapshots for export.
     */
    fun listSnapshots(): List<SnapshotInfo> {
        val dir = File(context.filesDir, SNAPSHOT_DIR)
        if (!dir.exists()) return emptyList()
        return dir.listFiles()
            ?.filter { it.isFile && it.name.endsWith(".zip", ignoreCase = true) }
            ?.sortedByDescending { it.lastModified() }
            ?.map { SnapshotInfo(it.name, it.length(), it.lastModified(), it.absolutePath) }
            ?: emptyList()
    }

    /**
     * Get a snapshot file for sharing via intent.
     */
    fun getSnapshotFile(filename: String): File? {
        val file = File(File(context.filesDir, SNAPSHOT_DIR), filename)
        return if (file.exists()) file else null
    }

    // ── Report builders ─────────────────────────────────────────

    private fun buildSummary(
        reason: String,
        timestamp: String,
        app: NetworkGuardApp
    ): String {
        val risk = app.detectionOrchestrator.riskAssessment.value
        val signals = app.detectionOrchestrator.recentSignals.value

        val summary = SnapshotSummary(
            formatVersion = 1,
            toolName = "GraphBurn",
            toolVersion = "3.0.0",
            captureReason = reason,
            captureTimestamp = timestamp,
            captureEpochMs = System.currentTimeMillis(),
            riskScore = risk.overallScore,
            riskCategory = risk.category.name,
            totalSignals = signals.size,
            criticalSignals = signals.count {
                it.severity == com.networkguard.research.detection.model.SignalSeverity.CRITICAL
            },
            highSignals = signals.count {
                it.severity == com.networkguard.research.detection.model.SignalSeverity.HIGH
            },
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
            androidVersion = Build.VERSION.RELEASE,
            securityPatch = Build.VERSION.SECURITY_PATCH
        )
        return json.encodeToString(SnapshotSummary.serializer(), summary)
    }

    private fun buildSignalsReport(app: NetworkGuardApp): String {
        val signals = app.detectionOrchestrator.recentSignals.value
        val entries = signals.map { signal ->
            SignalEntry(
                id = signal.id,
                timestamp = signal.timestamp,
                source = signal.source.name,
                type = signal.type,
                severity = signal.severity.name,
                confidence = signal.confidence,
                description = signal.description,
                metadata = signal.metadata,
                relatedSignalIds = signal.relatedSignalIds
            )
        }
        return json.encodeToString(
            ListSerializer(SignalEntry.serializer()),
            entries
        )
    }

    private fun buildRiskReport(app: NetworkGuardApp): String {
        val risk = app.detectionOrchestrator.riskAssessment.value
        val report = RiskReport(
            overallScore = risk.overallScore,
            category = risk.category.name,
            timestamp = risk.timestamp,
            explanationCount = risk.explanations.size,
            explanations = risk.explanations.map { exp ->
                ExplanationEntry(
                    title = exp.title,
                    detail = exp.detail,
                    severity = exp.severity.name,
                    recommendation = exp.recommendation
                )
            }
        )
        return json.encodeToString(RiskReport.serializer(), report)
    }

    private fun buildDeviceInfo(): String {
        val info = DeviceInfoReport(
            manufacturer = Build.MANUFACTURER,
            model = Build.MODEL,
            device = Build.DEVICE,
            product = Build.PRODUCT,
            androidVersion = Build.VERSION.RELEASE,
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH,
            buildFingerprint = Build.FINGERPRINT,
            bootloader = Build.BOOTLOADER,
            hardware = Build.HARDWARE,
            uptimeMs = SystemClock.elapsedRealtime(),
            uptimeHours = SystemClock.elapsedRealtime() / (3600 * 1000L),
            isEmulator = isEmulator(),
            abiList = Build.SUPPORTED_ABIS.toList()
        )
        return json.encodeToString(DeviceInfoReport.serializer(), info)
    }

    private fun buildNetworkState(): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }

        val state = NetworkStateReport(
            hasActiveNetwork = activeNetwork != null,
            transportWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
            transportCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true,
            transportVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
            isMetered = cm.isActiveNetworkMetered
        )
        return json.encodeToString(NetworkStateReport.serializer(), state)
    }

    private fun buildAuditReport(app: NetworkGuardApp): String {
        val audit = app.deviceAuditor.report.value
        val report = AuditSnapshotReport(
            timestamp = audit.timestamp,
            overallScore = audit.overallScore,
            passCount = audit.passCount,
            warnCount = audit.warnCount,
            failCount = audit.failCount,
            checks = audit.checks.map { check ->
                AuditCheckEntry(
                    id = check.id,
                    category = check.category.name,
                    title = check.title,
                    description = check.description,
                    status = check.status.name,
                    severity = check.severity.name,
                    recommendation = check.recommendation
                )
            }
        )
        return json.encodeToString(AuditSnapshotReport.serializer(), report)
    }

    private fun buildBaselineDrift(app: NetworkGuardApp): String {
        val drifts = app.behaviorBaseline.recentDrifts.value
        val entries = drifts.map { d ->
            DriftEntry(
                metric = d.metric,
                currentValue = d.currentValue,
                baselineMean = d.baselineMean,
                baselineStdDev = d.baselineStdDev,
                zScore = d.zScore,
                severity = d.severity.name
            )
        }
        return json.encodeToString(
            ListSerializer(DriftEntry.serializer()),
            entries
        )
    }

    private fun buildTimeline(app: NetworkGuardApp): String {
        val sb = StringBuilder()
        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)

        sb.appendLine("═══════════════════════════════════════════════════════════")
        sb.appendLine("  GRAPHBURN — FORENSIC TIMELINE")
        sb.appendLine("  Generated: ${dateFormat.format(Date())}")
        sb.appendLine("  Device: ${Build.MANUFACTURER} ${Build.MODEL}")
        sb.appendLine("  Android: ${Build.VERSION.RELEASE} (patch: ${Build.VERSION.SECURITY_PATCH})")
        sb.appendLine("═══════════════════════════════════════════════════════════")
        sb.appendLine()

        val signals = app.detectionOrchestrator.recentSignals.value
            .sortedBy { it.timestamp }

        if (signals.isEmpty()) {
            sb.appendLine("  No signals recorded in current session.")
        } else {
            for (signal in signals) {
                val time = dateFormat.format(Date(signal.timestamp))
                val icon = when (signal.severity) {
                    com.networkguard.research.detection.model.SignalSeverity.CRITICAL -> "🔴"
                    com.networkguard.research.detection.model.SignalSeverity.HIGH -> "🟠"
                    com.networkguard.research.detection.model.SignalSeverity.MEDIUM -> "🟡"
                    com.networkguard.research.detection.model.SignalSeverity.LOW -> "🔵"
                    com.networkguard.research.detection.model.SignalSeverity.INFO -> "⚪"
                }
                sb.appendLine("$icon [$time] [${signal.source.name}] ${signal.severity}")
                sb.appendLine("  ${signal.type}: ${signal.description}")
                if (signal.metadata.isNotEmpty()) {
                    for ((k, v) in signal.metadata) {
                        if (k != "ruleId") sb.appendLine("    $k = $v")
                    }
                }
                sb.appendLine()
            }
        }

        sb.appendLine("═══════════════════════════════════════════════════════════")
        sb.appendLine("  END OF TIMELINE — ${signals.size} events")
        sb.appendLine("═══════════════════════════════════════════════════════════")

        return sb.toString()
    }

    // ── Helpers ─────────────────────────────────────────────────

    private fun addJsonEntry(zos: ZipOutputStream, name: String, content: String) {
        zos.putNextEntry(ZipEntry(name))
        OutputStreamWriter(zos, Charsets.UTF_8).apply {
            write(content)
            flush()
        }
        zos.closeEntry()
    }

    private fun addTextEntry(zos: ZipOutputStream, name: String, content: String) {
        addJsonEntry(zos, name, content)  // same mechanism
    }

    private fun cleanOldSnapshots(dir: File) {
        val files = dir.listFiles()
            ?.filter { it.isFile && it.name.endsWith(".zip", ignoreCase = true) }
            ?.sortedByDescending { it.lastModified() }
            ?: return

        if (files.size > MAX_SNAPSHOTS) {
            files.drop(MAX_SNAPSHOTS).forEach { it.delete() }
        }
    }

    private fun isEmulator(): Boolean {
        return Build.FINGERPRINT.startsWith("generic") ||
            Build.FINGERPRINT.startsWith("unknown") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK") ||
            Build.MANUFACTURER.contains("Genymotion")
    }

    // ── Serializable report models ──────────────────────────────

    @Serializable
    data class SnapshotSummary(
        val formatVersion: Int,
        val toolName: String,
        val toolVersion: String,
        val captureReason: String,
        val captureTimestamp: String,
        val captureEpochMs: Long,
        val riskScore: Float,
        val riskCategory: String,
        val totalSignals: Int,
        val criticalSignals: Int,
        val highSignals: Int,
        val deviceModel: String,
        val androidVersion: String,
        val securityPatch: String
    )

    @Serializable
    data class SignalEntry(
        val id: String,
        val timestamp: Long,
        val source: String,
        val type: String,
        val severity: String,
        val confidence: Float,
        val description: String,
        val metadata: Map<String, String>,
        val relatedSignalIds: List<String>
    )

    @Serializable
    data class RiskReport(
        val overallScore: Float,
        val category: String,
        val timestamp: Long,
        val explanationCount: Int,
        val explanations: List<ExplanationEntry>
    )

    @Serializable
    data class ExplanationEntry(
        val title: String,
        val detail: String,
        val severity: String,
        val recommendation: String
    )

    @Serializable
    data class DeviceInfoReport(
        val manufacturer: String,
        val model: String,
        val device: String,
        val product: String,
        val androidVersion: String,
        val sdkInt: Int,
        val securityPatch: String,
        val buildFingerprint: String,
        val bootloader: String,
        val hardware: String,
        val uptimeMs: Long,
        val uptimeHours: Long,
        val isEmulator: Boolean,
        val abiList: List<String>
    )

    @Serializable
    data class NetworkStateReport(
        val hasActiveNetwork: Boolean,
        val transportWifi: Boolean,
        val transportCellular: Boolean,
        val transportVpn: Boolean,
        val isMetered: Boolean
    )

    @Serializable
    data class AuditSnapshotReport(
        val timestamp: Long,
        val overallScore: Int,
        val passCount: Int,
        val warnCount: Int,
        val failCount: Int,
        val checks: List<AuditCheckEntry>
    )

    @Serializable
    data class AuditCheckEntry(
        val id: String,
        val category: String,
        val title: String,
        val description: String,
        val status: String,
        val severity: String,
        val recommendation: String
    )

    @Serializable
    data class DriftEntry(
        val metric: String,
        val currentValue: Double,
        val baselineMean: Double,
        val baselineStdDev: Double,
        val zScore: Double,
        val severity: String
    )

    data class SnapshotInfo(
        val filename: String,
        val sizeBytes: Long,
        val createdMs: Long,
        val path: String
    )
}
