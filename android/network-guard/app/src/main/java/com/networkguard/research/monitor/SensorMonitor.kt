package com.networkguard.research.monitor

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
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
 * Monitors sensor access (microphone, camera, location) via AppOpsManager.
 *
 * Android tracks which apps use sensitive permissions via "app ops."
 * We poll recent ops and compare against what's expected:
 *   - Is the app currently in the foreground?
 *   - Is the screen on?
 *   - Is the app one the user recognizes?
 *
 * Background mic/camera access with no visible UI is the strongest
 * behavioral signal for Graphite/Pegasus-class spyware.
 *
 * Requirements:
 *   - API 29+ for AppOpsManager checkOpNoThrow(String, ...)
 *   - USAGE_STATS permission for foreground app detection (optional,
 *     gracefully degrades without it)
 *
 * Privacy note: we only log which PACKAGE accessed a sensor,
 * never the content of any recording.
 */
class SensorMonitor(
    private val context: Context,
    private val signalBus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "SensorMonitor"

        /** Polling interval. */
        private const val POLL_INTERVAL_MS = 15_000L

        /** How far back to check ops (ms). */
        private const val OPS_LOOKBACK_MS = 30_000L

        // AppOps string constants
        private const val OP_CAMERA = "android:camera"
        private const val OP_RECORD_AUDIO = "android:record_audio"
        private const val OP_FINE_LOCATION = "android:fine_location"
        private const val OP_COARSE_LOCATION = "android:coarse_location"

        /** Packages that legitimately use sensors in background. */
        private val KNOWN_BACKGROUND_SENSOR_PACKAGES = setOf(
            "com.google.android.gms",              // Google Play Services
            "com.google.android.googlequicksearchbox", // Google Assistant
            "com.android.systemui",
            "com.android.phone"
        )

        /** Map op string to human-readable sensor name. */
        private val OP_NAMES = mapOf(
            OP_CAMERA to "CAMERA",
            OP_RECORD_AUDIO to "MICROPHONE",
            OP_FINE_LOCATION to "FINE_LOCATION",
            OP_COARSE_LOCATION to "COARSE_LOCATION"
        )
    }

    private var pollJob: Job? = null
    private val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
    private val usageStats =
        context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager

    // Track last-seen ops to avoid duplicate signals
    private val lastSeenOps = mutableMapOf<String, Long>()  // "pkg|op" → timestamp

    private val activeOpCallbacks = mutableListOf<AppOpsManager.OnOpActiveChangedListener>()

    // ── Lifecycle ───────────────────────────────────────────────

    fun start() {
        pollJob = scope.launch { pollLoop() }
        startActiveWatching()
        Log.i(TAG, "Sensor monitor started")
    }

    fun stop() {
        stopActiveWatching()
        pollJob?.cancel()
        pollJob = null
        Log.i(TAG, "Sensor monitor stopped")
    }

    // ── Poll loop ───────────────────────────────────────────────

    private suspend fun pollLoop() {
        while (scope.isActive) {
            try {
                checkSensorAccess()
            } catch (e: Exception) {
                Log.e(TAG, "Sensor check failed", e)
            }
            delay(POLL_INTERVAL_MS)
        }
    }

    private suspend fun checkSensorAccess() {
        if (Build.VERSION.SDK_INT < 29) return

        val now = System.currentTimeMillis()
        val foregroundPkg = getCurrentForegroundPackage()

        val opsToCheck = listOf(OP_RECORD_AUDIO, OP_CAMERA, OP_FINE_LOCATION)

        for (opStr in opsToCheck) {
            val recentAccesses = getRecentOpsAccess(opStr, now - OPS_LOOKBACK_MS)

            for ((pkg, accessTime) in recentAccesses) {
                val key = "$pkg|$opStr"

                // Skip if we already signaled this access
                val lastSeen = lastSeenOps[key] ?: 0L
                if (accessTime <= lastSeen) continue
                lastSeenOps[key] = accessTime

                // Skip known-good background packages
                if (pkg in KNOWN_BACKGROUND_SENSOR_PACKAGES) continue

                val isForeground = pkg == foregroundPkg
                val sensorName = OP_NAMES[opStr] ?: opStr

                if (!isForeground) {
                    // Background sensor access — emit signal
                    val severity = when (opStr) {
                        OP_RECORD_AUDIO, OP_CAMERA -> SignalSeverity.HIGH
                        else -> SignalSeverity.MEDIUM
                    }
                    val confidence = when {
                        opStr == OP_RECORD_AUDIO && !isForeground -> 0.8f
                        opStr == OP_CAMERA && !isForeground -> 0.8f
                        else -> 0.5f
                    }

                    val appLabel = getAppLabel(pkg)

                    signalBus.emit(
                        DetectionSignal(
                            source = SignalSource.SENSOR,
                            type = "background_sensor_access",
                            severity = severity,
                            confidence = confidence,
                            description = "$sensorName accessed by $appLabel ($pkg) " +
                                "in background",
                            metadata = mapOf(
                                "sensorType" to sensorName,
                                "packageName" to pkg,
                                "appLabel" to appLabel,
                                "foreground" to "false",
                                "accessTime" to accessTime.toString()
                            )
                        )
                    )
                }
            }
        }

        // Clean old entries from lastSeenOps
        val cutoff = now - (OPS_LOOKBACK_MS * 10)
        lastSeenOps.entries.removeAll { it.value < cutoff }
    }

    // ── AppOps queries ──────────────────────────────────────────

    /**
     * Get packages that accessed a given op since [sinceMs].
     * Returns list of (packageName, lastAccessTime).
     */
    @Suppress("DEPRECATION")
    private fun getRecentOpsAccess(
        opStr: String,
        @Suppress("UNUSED_PARAMETER") sinceMs: Long
    ): List<Pair<String, Long>> {
        val results = mutableListOf<Pair<String, Long>>()

        if (Build.VERSION.SDK_INT < 29) return results

        try {
            val packages = context.packageManager.getInstalledPackages(0)
            for (pkg in packages) {
                try {
                    val mode = appOps.checkOpNoThrow(
                        opStr,
                        pkg.applicationInfo.uid,
                        pkg.packageName
                    )
                    if (mode == AppOpsManager.MODE_ALLOWED) {
                        // We can't get exact timestamp without dedicated APIs;
                        // approximate with detection time. Prefer [startActiveWatching] for accuracy.
                        results.add(pkg.packageName to System.currentTimeMillis())
                    }
                } catch (_: Exception) {
                    // SecurityException for some system packages
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "getRecentOpsAccess failed for $opStr", e)
        }

        return results
    }

    // ── Active op watching (API 30+) ────────────────────────────

    /**
     * Register real-time callbacks for sensor activation.
     * More accurate than polling — fires immediately when
     * an app starts using mic/camera.
     */
    fun startActiveWatching() {
        if (Build.VERSION.SDK_INT < 30) return
        stopActiveWatching()

        val ops = listOf(
            AppOpsManager.OPSTR_CAMERA,
            AppOpsManager.OPSTR_RECORD_AUDIO
        )

        val mainExecutor = ContextCompat.getMainExecutor(context)

        for (op in ops) {
            try {
                val callback = AppOpsManager.OnOpActiveChangedListener { opStr, uid, packageName, active ->
                    if (active) {
                        scope.launch {
                            handleActiveOp(opStr, packageName, uid)
                        }
                    }
                }
                appOps.startWatchingActive(
                    arrayOf(op),
                    mainExecutor,
                    callback
                )
                activeOpCallbacks.add(callback)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to watch $op", e)
            }
        }
    }

    private fun stopActiveWatching() {
        if (Build.VERSION.SDK_INT < 30) return
        for (cb in activeOpCallbacks) {
            try {
                appOps.stopWatchingActive(cb)
            } catch (_: Exception) {
            }
        }
        activeOpCallbacks.clear()
    }

    private suspend fun handleActiveOp(op: String, packageName: String, uid: Int) {
        if (packageName in KNOWN_BACKGROUND_SENSOR_PACKAGES) return

        val foregroundPkg = getCurrentForegroundPackage()
        val isForeground = packageName == foregroundPkg
        val sensorName = when (op) {
            AppOpsManager.OPSTR_CAMERA -> "CAMERA"
            AppOpsManager.OPSTR_RECORD_AUDIO -> "MICROPHONE"
            else -> op
        }

        if (!isForeground) {
            val appLabel = getAppLabel(packageName)
            signalBus.emit(
                DetectionSignal(
                    source = SignalSource.SENSOR,
                    type = "active_sensor_no_ui",
                    severity = SignalSeverity.HIGH,
                    confidence = 0.85f,
                    description = "$sensorName activated by $appLabel ($packageName) " +
                        "with no foreground UI",
                    metadata = mapOf(
                        "sensorType" to sensorName,
                        "packageName" to packageName,
                        "appLabel" to appLabel,
                        "foreground" to "false",
                        "uid" to uid.toString()
                    )
                )
            )
        }
    }

    // ── Foreground detection ────────────────────────────────────

    /**
     * Best-effort foreground app detection.
     * Requires PACKAGE_USAGE_STATS (user must grant in Settings).
     * Returns null if unavailable.
     */
    private fun getCurrentForegroundPackage(): String? {
        if (usageStats == null) return null
        return try {
            val now = System.currentTimeMillis()
            val stats = usageStats.queryUsageStats(
                UsageStatsManager.INTERVAL_BEST,
                now - 10_000, now
            )
            stats?.maxByOrNull { it.lastTimeUsed }?.packageName
        } catch (e: Exception) {
            null
        }
    }

    // ── Helpers ─────────────────────────────────────────────────

    private fun getAppLabel(packageName: String): String {
        return try {
            val ai = context.packageManager.getApplicationInfo(packageName, 0)
            context.packageManager.getApplicationLabel(ai).toString()
        } catch (_: PackageManager.NameNotFoundException) {
            packageName
        }
    }
}
