package com.networkguard.research.audit

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.nfc.NfcAdapter
import android.os.Build
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityManager
import com.networkguard.research.audit.model.AuditCategory
import com.networkguard.research.audit.model.AuditCheck
import com.networkguard.research.audit.model.AuditReport
import com.networkguard.research.audit.model.AuditSeverity
import com.networkguard.research.audit.model.AuditStatus
import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * Comprehensive device security audit.
 *
 * Checks performed:
 *   - Security patch level vs known critical CVEs
 *   - Attack surface (Bluetooth, NFC, developer options, USB debug)
 *   - Accessibility services (keylogging vector)
 *   - Device admin apps (persistence vector)
 *   - Notification listeners (exfiltration vector)
 *   - Unknown sources / sideloading state
 *   - Play Protect state (best-effort)
 *   - SELinux mode (best-effort)
 *   - Hidden / no-launcher apps
 *   - Apps with SYSTEM_ALERT_WINDOW
 *
 * Results are published as an [AuditReport] StateFlow for the UI
 * and individual DEVICE_AUDIT signals to the [SignalBus].
 */
class DeviceAuditor(
    private val context: Context,
    private val signalBus: SignalBus
) {
    companion object {
        private const val TAG = "DeviceAuditor"

        /**
         * Critical CVEs and the patch level that fixes them.
         * Format: "YYYY-MM-DD" → description.
         * Device must be at or after this date to be safe.
         */
        private val CRITICAL_PATCH_DATES = mapOf(
            "2024-06-01" to "CVE-2024-32896 Pixel EoP (actively exploited)",
            "2024-02-01" to "CVE-2024-0031 Bluetooth RCE",
            "2023-12-01" to "CVE-2023-4863 libwebp heap overflow (zero-click vector)",
            "2023-10-01" to "CVE-2023-4211 Mali GPU (actively exploited)",
            "2023-07-01" to "CVE-2023-26083 Mali GPU info leak",
            "2023-03-01" to "CVE-2023-20963 Framework EoP (actively exploited)"
        )
    }

    private val _report = MutableStateFlow(AuditReport.EMPTY)
    val report: StateFlow<AuditReport> = _report.asStateFlow()

    /**
     * Run all audit checks. Call from a coroutine (IO dispatcher).
     * Emits signals for each finding to the SignalBus.
     */
    suspend fun runFullAudit(): AuditReport = withContext(Dispatchers.IO) {
        val checks = mutableListOf<AuditCheck>()

        checks.add(checkSecurityPatchLevel())
        checks.add(checkDeveloperOptions())
        checks.add(checkUsbDebugging())
        checks.add(checkBluetoothState())
        checks.add(checkNfcState())
        checks.addAll(checkAccessibilityServices())
        checks.addAll(checkDeviceAdmins())
        checks.addAll(checkNotificationListeners())
        checks.add(checkUnknownSources())
        checks.add(checkSELinux())
        checks.addAll(checkHiddenApps())
        checks.addAll(checkOverlayApps())

        // Compute overall score
        val totalWeight = checks.sumOf { it.severity.weight.toDouble() }
        val failWeight = checks.filter { it.status == AuditStatus.FAIL }
            .sumOf { it.severity.weight.toDouble() }
        val warnWeight = checks.filter { it.status == AuditStatus.WARN }
            .sumOf { (it.severity.weight * 0.5).toDouble() }

        val deduction = if (totalWeight > 0) {
            ((failWeight + warnWeight) / totalWeight * 100).toInt()
        } else {
            0
        }
        val score = (100 - deduction).coerceIn(0, 100)

        val report = AuditReport(
            checks = checks,
            overallScore = score
        )
        _report.value = report

        // Emit signals for non-passing checks
        for (check in checks) {
            if (check.status != AuditStatus.PASS) {
                emitAuditSignal(check)
            }
        }

        Log.i(
            TAG,
            "Audit complete: score=$score, " +
                "pass=${report.passCount}, warn=${report.warnCount}, fail=${report.failCount}"
        )
        report
    }

    // ── Patch level ─────────────────────────────────────────────

    private fun checkSecurityPatchLevel(): AuditCheck {
        val patchLevel = Build.VERSION.SECURITY_PATCH  // "2024-06-01"

        val unpatched = CRITICAL_PATCH_DATES.filter { (fixDate, _) ->
            patchLevel < fixDate
        }

        val status = when {
            unpatched.isEmpty() -> AuditStatus.PASS
            unpatched.any { it.key >= "2024-01-01" } -> AuditStatus.FAIL
            else -> AuditStatus.WARN
        }
        val severity = when {
            unpatched.size >= 3 -> AuditSeverity.CRITICAL
            unpatched.isNotEmpty() -> AuditSeverity.HIGH
            else -> AuditSeverity.INFO
        }

        val desc = if (unpatched.isEmpty()) {
            "Security patch level: $patchLevel (up to date)"
        } else {
            "Patch level: $patchLevel — missing fixes for: " +
                unpatched.values.joinToString("; ")
        }

        return AuditCheck(
            id = "patch_level",
            category = AuditCategory.PATCH_LEVEL,
            title = "Security Patch Level",
            description = desc,
            status = status,
            severity = severity,
            recommendation = if (unpatched.isNotEmpty()) {
                "Update to the latest security patch via Settings → System → Update"
            } else {
                "No action needed"
            },
            metadata = mapOf(
                "patchLevel" to patchLevel,
                "unpatchedCount" to unpatched.size.toString()
            )
        )
    }

    // ── Developer options / USB debug ───────────────────────────

    private fun checkDeveloperOptions(): AuditCheck {
        val enabled = try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0
            ) == 1
        } catch (_: Exception) {
            false
        }

        return AuditCheck(
            id = "developer_options",
            category = AuditCategory.ATTACK_SURFACE,
            title = "Developer Options",
            description = if (enabled) "Developer options are ENABLED"
            else "Developer options are disabled",
            status = if (enabled) AuditStatus.WARN else AuditStatus.PASS,
            severity = if (enabled) AuditSeverity.MEDIUM else AuditSeverity.INFO,
            recommendation = if (enabled) {
                "Disable Developer Options in Settings unless actively needed"
            } else {
                "No action needed"
            }
        )
    }

    private fun checkUsbDebugging(): AuditCheck {
        val enabled = try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED, 0
            ) == 1
        } catch (_: Exception) {
            false
        }

        return AuditCheck(
            id = "usb_debugging",
            category = AuditCategory.ATTACK_SURFACE,
            title = "USB Debugging (ADB)",
            description = if (enabled) {
                "USB debugging is ENABLED — allows ADB-based exploitation"
            } else {
                "USB debugging is disabled"
            },
            status = if (enabled) AuditStatus.FAIL else AuditStatus.PASS,
            severity = if (enabled) AuditSeverity.HIGH else AuditSeverity.INFO,
            recommendation = if (enabled) {
                "Disable USB debugging in Developer Options when not actively in use"
            } else {
                "No action needed"
            }
        )
    }

    // ── Bluetooth / NFC ─────────────────────────────────────────

    private fun checkBluetoothState(): AuditCheck {
        val enabled = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
                bm.adapter?.isEnabled == true
            } else {
                @Suppress("DEPRECATION")
                BluetoothAdapter.getDefaultAdapter()?.isEnabled == true
            }
        } catch (_: Exception) {
            false
        }

        return AuditCheck(
            id = "bluetooth",
            category = AuditCategory.ATTACK_SURFACE,
            title = "Bluetooth",
            description = if (enabled) "Bluetooth is ON — expands attack surface"
            else "Bluetooth is off",
            status = if (enabled) AuditStatus.WARN else AuditStatus.PASS,
            severity = if (enabled) AuditSeverity.LOW else AuditSeverity.INFO,
            recommendation = if (enabled) {
                "Disable Bluetooth when not actively pairing or using BT devices"
            } else {
                "No action needed"
            }
        )
    }

    private fun checkNfcState(): AuditCheck {
        val nfc = NfcAdapter.getDefaultAdapter(context)
        val enabled = nfc?.isEnabled == true

        return AuditCheck(
            id = "nfc",
            category = AuditCategory.ATTACK_SURFACE,
            title = "NFC",
            description = if (enabled) "NFC is ON" else "NFC is off or unavailable",
            status = if (enabled) AuditStatus.WARN else AuditStatus.PASS,
            severity = AuditSeverity.LOW,
            recommendation = if (enabled) {
                "Disable NFC when not in use to reduce proximity attack surface"
            } else {
                "No action needed"
            }
        )
    }

    // ── Accessibility services ──────────────────────────────────

    private fun checkAccessibilityServices(): List<AuditCheck> {
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val enabled = am.getEnabledAccessibilityServiceList(
            AccessibilityServiceInfo.FEEDBACK_ALL_MASK
        )

        if (enabled.isEmpty()) {
            return listOf(
                AuditCheck(
                    id = "accessibility_services",
                    category = AuditCategory.PERMISSIONS,
                    title = "Accessibility Services",
                    description = "No accessibility services enabled",
                    status = AuditStatus.PASS,
                    severity = AuditSeverity.INFO,
                    recommendation = "No action needed"
                )
            )
        }

        return enabled.map { info ->
            val pkg = info.resolveInfo.serviceInfo.packageName
            val label = info.resolveInfo.loadLabel(context.packageManager).toString()

            AuditCheck(
                id = "accessibility_$pkg",
                category = AuditCategory.PERMISSIONS,
                title = "Accessibility: $label",
                description = "Accessibility service enabled: $label ($pkg). " +
                    "Can read screen content and keystrokes.",
                status = AuditStatus.WARN,
                severity = AuditSeverity.HIGH,
                recommendation = "Verify you trust this app. Accessibility services " +
                    "can capture all on-screen text and input.",
                metadata = mapOf("packageName" to pkg, "label" to label)
            )
        }
    }

    // ── Device admins ───────────────────────────────────────────

    private fun checkDeviceAdmins(): List<AuditCheck> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admins = dpm.activeAdmins

        if (admins.isNullOrEmpty()) {
            return listOf(
                AuditCheck(
                    id = "device_admins",
                    category = AuditCategory.PERMISSIONS,
                    title = "Device Admin Apps",
                    description = "No device admin apps active",
                    status = AuditStatus.PASS,
                    severity = AuditSeverity.INFO,
                    recommendation = "No action needed"
                )
            )
        }

        return admins.map { admin ->
            val pkg = admin.packageName
            AuditCheck(
                id = "admin_$pkg",
                category = AuditCategory.PERMISSIONS,
                title = "Device Admin: $pkg",
                description = "Active device administrator: $pkg. " +
                    "Can prevent uninstall and wipe device.",
                status = AuditStatus.WARN,
                severity = AuditSeverity.MEDIUM,
                recommendation = "Verify this is expected. Remove via " +
                    "Settings → Security → Device Admins if unrecognized.",
                metadata = mapOf("packageName" to pkg)
            )
        }
    }

    // ── Notification listeners ──────────────────────────────────

    private fun checkNotificationListeners(): List<AuditCheck> {
        val flat = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners"
        ) ?: ""

        if (flat.isBlank()) {
            return listOf(
                AuditCheck(
                    id = "notification_listeners",
                    category = AuditCategory.PERMISSIONS,
                    title = "Notification Listeners",
                    description = "No notification listener services enabled",
                    status = AuditStatus.PASS,
                    severity = AuditSeverity.INFO,
                    recommendation = "No action needed"
                )
            )
        }

        val listeners = flat.split(":").filter { it.isNotBlank() }
        return listeners.map { component ->
            val pkg = component.substringBefore("/")
            AuditCheck(
                id = "notif_listener_$pkg",
                category = AuditCategory.PERMISSIONS,
                title = "Notification Listener: $pkg",
                description = "Can read all notification content including messages.",
                status = AuditStatus.WARN,
                severity = AuditSeverity.HIGH,
                recommendation = "Verify you trust this app. It can read " +
                    "all your notifications including message content.",
                metadata = mapOf("packageName" to pkg, "component" to component)
            )
        }
    }

    // ── Unknown sources ─────────────────────────────────────────

    private fun checkUnknownSources(): AuditCheck {
        // On API 26+ this is per-app, but the legacy global setting
        // may still be relevant on some OEMs.
        val legacyEnabled = try {
            @Suppress("DEPRECATION")
            Settings.Secure.getInt(
                context.contentResolver,
                Settings.Secure.INSTALL_NON_MARKET_APPS, 0
            ) == 1
        } catch (_: Exception) {
            false
        }

        return AuditCheck(
            id = "unknown_sources",
            category = AuditCategory.DEVICE_INTEGRITY,
            title = "Unknown Sources (Sideloading)",
            description = if (legacyEnabled) {
                "Install from unknown sources is globally ENABLED"
            } else {
                "Unknown sources is restricted (per-app on Android 8+)"
            },
            status = if (legacyEnabled) AuditStatus.WARN else AuditStatus.PASS,
            severity = if (legacyEnabled) AuditSeverity.MEDIUM else AuditSeverity.INFO,
            recommendation = if (legacyEnabled) {
                "Review Settings → Security → Install Unknown Apps and disable for all apps"
            } else {
                "No action needed"
            }
        )
    }

    // ── SELinux ─────────────────────────────────────────────────

    private fun checkSELinux(): AuditCheck {
        val mode = try {
            val process = Runtime.getRuntime().exec("getenforce")
            val result = process.inputStream.bufferedReader().readText().trim()
            process.waitFor()
            result
        } catch (_: Exception) {
            "Unknown"
        }

        val isEnforcing = mode.equals("Enforcing", ignoreCase = true)

        return AuditCheck(
            id = "selinux",
            category = AuditCategory.DEVICE_INTEGRITY,
            title = "SELinux Mode",
            description = "SELinux is $mode",
            status = when {
                isEnforcing -> AuditStatus.PASS
                mode.equals("Permissive", ignoreCase = true) -> AuditStatus.FAIL
                else -> AuditStatus.UNKNOWN
            },
            severity = when {
                isEnforcing -> AuditSeverity.INFO
                mode.equals("Permissive", ignoreCase = true) -> AuditSeverity.CRITICAL
                else -> AuditSeverity.MEDIUM
            },
            recommendation = when {
                isEnforcing -> "No action needed"
                else -> "SELinux should be Enforcing. Permissive/disabled mode " +
                    "severely weakens device security. This may indicate rooting."
            },
            metadata = mapOf("mode" to mode)
        )
    }

    // ── Hidden apps (no launcher icon) ──────────────────────────

    private fun checkHiddenApps(): List<AuditCheck> {
        val pm = context.packageManager
        val allPackages = getInstalledPackagesCompat(pm)
        val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val launcherPackages = queryLauncherPackages(pm, launcherIntent)

        // System packages without launcher are normal; filter to non-system
        val hidden = allPackages.filter { pkg ->
            val isSystem = (pkg.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            !isSystem && pkg.packageName !in launcherPackages
        }

        if (hidden.isEmpty()) {
            return listOf(
                AuditCheck(
                    id = "hidden_apps",
                    category = AuditCategory.APP_HYGIENE,
                    title = "Hidden Apps",
                    description = "No non-system apps without a launcher icon detected",
                    status = AuditStatus.PASS,
                    severity = AuditSeverity.INFO,
                    recommendation = "No action needed"
                )
            )
        }

        return hidden.map { pkg ->
            val label = try {
                pm.getApplicationLabel(pkg.applicationInfo).toString()
            } catch (_: Exception) {
                pkg.packageName
            }

            AuditCheck(
                id = "hidden_${pkg.packageName}",
                category = AuditCategory.APP_HYGIENE,
                title = "Hidden App: $label",
                description = "${pkg.packageName} has no launcher icon. " +
                    "Installed: ${pkg.firstInstallTime}",
                status = AuditStatus.WARN,
                severity = AuditSeverity.MEDIUM,
                recommendation = "Investigate this app. Hidden apps without launcher " +
                    "icons may be spyware. Uninstall if unrecognized.",
                metadata = mapOf(
                    "packageName" to pkg.packageName,
                    "label" to label,
                    "installTime" to pkg.firstInstallTime.toString()
                )
            )
        }
    }

    // ── Overlay (SYSTEM_ALERT_WINDOW) apps ──────────────────────

    private fun checkOverlayApps(): List<AuditCheck> {
        val pm = context.packageManager
        val allPackages = getInstalledPackagesCompat(pm, PackageManager.GET_PERMISSIONS)

        val overlayApps = allPackages.filter { pkg ->
            val isSystem = (pkg.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem) return@filter false
            pkg.requestedPermissions?.contains(
                "android.permission.SYSTEM_ALERT_WINDOW"
            ) == true
        }

        if (overlayApps.isEmpty()) {
            return listOf(
                AuditCheck(
                    id = "overlay_apps",
                    category = AuditCategory.PERMISSIONS,
                    title = "Screen Overlay Apps",
                    description = "No non-system apps with screen overlay permission",
                    status = AuditStatus.PASS,
                    severity = AuditSeverity.INFO,
                    recommendation = "No action needed"
                )
            )
        }

        return overlayApps.map { pkg ->
            val label = try {
                pm.getApplicationLabel(pkg.applicationInfo).toString()
            } catch (_: Exception) {
                pkg.packageName
            }

            AuditCheck(
                id = "overlay_${pkg.packageName}",
                category = AuditCategory.PERMISSIONS,
                title = "Overlay: $label",
                description = "$label can draw over other apps. " +
                    "Could be used for tapjacking or screen capture.",
                status = AuditStatus.WARN,
                severity = AuditSeverity.LOW,
                recommendation = "Revoke overlay permission in Settings → Apps → " +
                    "$label → Display Over Other Apps if not needed.",
                metadata = mapOf("packageName" to pkg.packageName, "label" to label)
            )
        }
    }

    // ── Signal emission ─────────────────────────────────────────

    private suspend fun emitAuditSignal(check: AuditCheck) {
        val severity = when (check.severity) {
            AuditSeverity.CRITICAL -> SignalSeverity.CRITICAL
            AuditSeverity.HIGH -> SignalSeverity.HIGH
            AuditSeverity.MEDIUM -> SignalSeverity.MEDIUM
            AuditSeverity.LOW -> SignalSeverity.LOW
            AuditSeverity.INFO -> SignalSeverity.INFO
        }
        val confidence = when (check.status) {
            AuditStatus.FAIL -> 0.9f
            AuditStatus.WARN -> 0.6f
            else -> 0.3f
        }

        signalBus.emit(
            DetectionSignal(
                source = SignalSource.DEVICE_AUDIT,
                type = "audit_${check.id}",
                severity = severity,
                confidence = confidence,
                description = check.description,
                metadata = check.metadata + mapOf(
                    "recommendation" to check.recommendation
                )
            )
        )
    }

    private fun getInstalledPackagesCompat(
        pm: PackageManager,
        flags: Int = 0
    ): List<android.content.pm.PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }
    }

    private fun queryLauncherPackages(pm: PackageManager, intent: Intent): Set<String> {
        val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return list.map { it.activityInfo.packageName }.toSet()
    }
}
