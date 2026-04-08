package com.networkguard.research.monitor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Monitors system-level events relevant to threat detection:
 *   - Screen on/off state
 *   - User presence
 *   - Power state
 *   - Package installs/removals
 *   - Device uptime (reboot hygiene)
 *
 * Emits SYSTEM-source [DetectionSignal]s for correlation rules to consume.
 */
class SystemEventMonitor(
    private val context: Context,
    private val signalBus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "SystemEventMon"

        /** Uptime threshold for reboot reminder. */
        private const val REBOOT_REMIND_MS = 24 * 60 * 60 * 1000L  // 24 hours
        /** Uptime check interval. */
        private const val UPTIME_CHECK_INTERVAL_MS = 60 * 60 * 1000L  // 1 hour
    }

    private var receiver: SystemReceiver? = null
    private var uptimeJob: Job? = null
    private var lastRebootReminder = 0L

    // ── Lifecycle ───────────────────────────────────────────────

    fun start() {
        registerReceiver()
        uptimeJob = scope.launch { uptimeCheckLoop() }
        Log.i(TAG, "System event monitor started")
    }

    fun stop() {
        unregisterReceiver()
        uptimeJob?.cancel()
        uptimeJob = null
        Log.i(TAG, "System event monitor stopped")
    }

    // ── Broadcast receiver ──────────────────────────────────────

    private fun registerReceiver() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_POWER_CONNECTED)
            addAction(Intent.ACTION_POWER_DISCONNECTED)
        }

        val pkgFilter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }

        receiver = SystemReceiver()

        val flags = ContextCompat.RECEIVER_NOT_EXPORTED

        ContextCompat.registerReceiver(context, receiver, filter, flags)
        ContextCompat.registerReceiver(context, receiver, pkgFilter, flags)
    }

    private fun unregisterReceiver() {
        receiver?.let {
            try {
                context.unregisterReceiver(it)
            } catch (_: Exception) {
            }
        }
        receiver = null
    }

    private inner class SystemReceiver : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            scope.launch {
                when (intent.action) {
                    Intent.ACTION_SCREEN_ON -> emitSystemEvent("screen_on")
                    Intent.ACTION_SCREEN_OFF -> emitSystemEvent("screen_off")
                    Intent.ACTION_USER_PRESENT -> emitSystemEvent("user_present")
                    Intent.ACTION_POWER_CONNECTED -> emitSystemEvent("power_connected")
                    Intent.ACTION_POWER_DISCONNECTED -> emitSystemEvent("power_disconnected")

                    Intent.ACTION_PACKAGE_ADDED -> {
                        val pkg = intent.data?.schemeSpecificPart ?: return@launch
                        val isUpdate = intent.getBooleanExtra(
                            Intent.EXTRA_REPLACING, false
                        )
                        handlePackageEvent(pkg, isUpdate)
                    }

                    Intent.ACTION_PACKAGE_REPLACED -> {
                        val pkg = intent.data?.schemeSpecificPart ?: return@launch
                        handlePackageEvent(pkg, isUpdate = true)
                    }

                    Intent.ACTION_PACKAGE_REMOVED -> {
                        val pkg = intent.data?.schemeSpecificPart ?: return@launch
                        emitSystemEvent(
                            "package_removed",
                            mapOf("packageName" to pkg)
                        )
                    }
                }
            }
        }
    }

    // ── Event emission ──────────────────────────────────────────

    private suspend fun emitSystemEvent(
        type: String,
        metadata: Map<String, String> = emptyMap()
    ) {
        signalBus.emit(
            DetectionSignal(
                source = SignalSource.SYSTEM,
                type = type,
                severity = SignalSeverity.INFO,
                confidence = 1.0f,
                description = "System event: $type",
                metadata = metadata
            )
        )
    }

    // ── Package install handling ─────────────────────────────────

    private suspend fun handlePackageEvent(pkg: String, isUpdate: Boolean) {
        val eventType = if (isUpdate) "package_updated" else "package_installed"

        // New installs from unknown sources are suspicious
        val severity: SignalSeverity
        val confidence: Float
        val description: String

        if (!isUpdate) {
            val installer = getInstallerPackage(pkg)
            val isSideloaded = installer == null || installer == "com.google.android.packageinstaller"

            severity = if (isSideloaded) SignalSeverity.MEDIUM else SignalSeverity.INFO
            confidence = if (isSideloaded) 0.5f else 0.2f
            description = if (isSideloaded) {
                "Sideloaded package installed: $pkg"
            } else {
                "Package installed from $installer: $pkg"
            }

            // Check if newly installed app has suspicious permissions
            checkNewPackagePermissions(pkg)
        } else {
            severity = SignalSeverity.INFO
            confidence = 0.1f
            description = "Package updated: $pkg"
        }

        signalBus.emit(
            DetectionSignal(
                source = SignalSource.SYSTEM,
                type = eventType,
                severity = severity,
                confidence = confidence,
                description = description,
                metadata = mapOf(
                    "packageName" to pkg,
                    "isUpdate" to isUpdate.toString()
                )
            )
        )
    }

    private fun getInstallerPackage(pkg: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(pkg)
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Check if a newly installed package requests dangerous permissions
     * commonly abused by spyware.
     */
    private suspend fun checkNewPackagePermissions(pkg: String) {
        try {
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    pkg,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            }
            val perms = pi.requestedPermissions ?: return

            val dangerousPerms = setOf(
                "android.permission.RECORD_AUDIO",
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
                "android.permission.READ_CALL_LOG",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW"
            )

            val found = perms.filter { it in dangerousPerms }
            if (found.size >= 3) {
                signalBus.emit(
                    DetectionSignal(
                        source = SignalSource.SYSTEM,
                        type = "suspicious_new_package",
                        severity = SignalSeverity.MEDIUM,
                        confidence = 0.6f,
                        description = "New package $pkg requests ${found.size} " +
                            "sensitive permissions: ${found.joinToString(", ")}",
                        metadata = mapOf(
                            "packageName" to pkg,
                            "dangerousPermCount" to found.size.toString(),
                            "permissions" to found.joinToString(",")
                        )
                    )
                )
            }
        } catch (_: Exception) {
        }
    }

    // ── Uptime / reboot hygiene ─────────────────────────────────

    private suspend fun uptimeCheckLoop() {
        // Initial delay — don't nag immediately after boot
        delay(5 * 60 * 1000L)

        while (scope.isActive) {
            checkUptime()
            delay(UPTIME_CHECK_INTERVAL_MS)
        }
    }

    private suspend fun checkUptime() {
        val uptimeMs = SystemClock.elapsedRealtime()
        val now = System.currentTimeMillis()

        if (uptimeMs > REBOOT_REMIND_MS && now - lastRebootReminder > UPTIME_CHECK_INTERVAL_MS) {
            lastRebootReminder = now
            val uptimeHours = uptimeMs / (60 * 60 * 1000L)

            signalBus.emit(
                DetectionSignal(
                    source = SignalSource.SYSTEM,
                    type = "reboot_recommended",
                    severity = SignalSeverity.LOW,
                    confidence = 0.9f,
                    description = "Device uptime: ${uptimeHours}h. " +
                        "Regular reboots reduce dwell time for " +
                        "non-persistent implants.",
                    metadata = mapOf(
                        "uptimeMs" to uptimeMs.toString(),
                        "uptimeHours" to uptimeHours.toString()
                    )
                )
            )
        }
    }
}
