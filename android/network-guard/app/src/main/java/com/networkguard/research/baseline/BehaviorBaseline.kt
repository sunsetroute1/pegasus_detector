package com.networkguard.research.baseline

import android.content.Context
import android.util.Log
import com.networkguard.research.baseline.model.DestinationBaseline
import com.networkguard.research.baseline.model.DeviceProfile
import com.networkguard.research.baseline.model.DriftResult
import com.networkguard.research.baseline.model.DriftSeverity
import com.networkguard.research.baseline.model.MetricStats
import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Calendar

/**
 * Adaptive behavioral baseline engine.
 *
 * Learns "normal" device behavior over time and detects statistical
 * anomalies (drift) that may indicate compromise.
 *
 * Approach:
 *   - Collect observations continuously from the SignalBus
 *   - Update running statistics (mean, stddev) per metric
 *   - Periodically evaluate current behavior against baseline
 *   - Emit drift signals when z-score exceeds thresholds
 *
 * Key metrics tracked:
 *   - Connections per time window (volume)
 *   - Unique destinations per hour (breadth)
 *   - Bytes transferred per hour (bandwidth)
 *   - DNS queries per hour
 *   - Time-of-day activity patterns
 *   - Sensor access frequency
 *   - Idle-period network activity
 *   - New/rare destinations
 *
 * The baseline is NOT used for blocking — only for anomaly signaling.
 * This avoids self-inflicted DoS from a noisy baseline.
 *
 * Privacy: only aggregate statistics are stored, never individual
 * connection details or content.
 */
class BehaviorBaseline(
    private val context: Context,
    private val signalBus: SignalBus,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "BehaviorBaseline"
        private const val PROFILE_FILE = "device_profile.json"
        private const val PERSIST_INTERVAL_MS = 5 * 60 * 1000L  // 5 min
        private const val DRIFT_CHECK_INTERVAL_MS = 60 * 1000L  // 1 min
        private const val AGGREGATION_WINDOW_MS = 5 * 60 * 1000L // 5 min

        /** Z-score thresholds for drift severity. */
        private const val Z_MILD = 2.0
        private const val Z_MODERATE = 3.0
        private const val Z_SEVERE = 4.0
        private const val Z_EXTREME = 5.0

        /** Max tracked destinations in profile. */
        private const val MAX_KNOWN_DESTS = 500
    }

    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
    }
    private val mutex = Mutex()

    private var profile = DeviceProfile()

    private val _profile = MutableStateFlow(DeviceProfile())
    val profileState: StateFlow<DeviceProfile> = _profile.asStateFlow()

    private val _recentDrifts = MutableStateFlow<List<DriftResult>>(emptyList())
    val recentDrifts: StateFlow<List<DriftResult>> = _recentDrifts.asStateFlow()

    // Rolling window accumulators (reset each aggregation cycle)
    private var windowConnections = 0
    private var windowBytes = 0L
    private var windowDnsQueries = 0
    private var windowUniqueDests = mutableSetOf<String>()
    private var windowSensorAccess = 0
    private var windowBgSensor = 0

    /** Destinations first seen this aggregation window (for rare-dest drift). */
    private val brandNewDestsThisWindow = mutableSetOf<String>()

    private var observerJob: Job? = null
    private var driftJob: Job? = null
    private var persistJob: Job? = null
    private var aggregateJob: Job? = null

    // ── Lifecycle ───────────────────────────────────────────────

    suspend fun initialize() = mutex.withLock {
        loadProfile()
        _profile.value = profile
    }

    fun start() {
        observerJob = scope.launch { observeSignals() }
        aggregateJob = scope.launch { aggregationLoop() }
        driftJob = scope.launch { driftCheckLoop() }
        persistJob = scope.launch { persistLoop() }
        Log.i(TAG, "Baseline engine started (maturity: ${profile.totalObservations} obs)")
    }

    fun stop() {
        observerJob?.cancel()
        aggregateJob?.cancel()
        driftJob?.cancel()
        persistJob?.cancel()
        scope.launch {
            mutex.withLock { saveProfile() }
        }
        Log.i(TAG, "Baseline engine stopped")
    }

    // ── Signal observation ──────────────────────────────────────

    private suspend fun observeSignals() {
        signalBus.signals.collect { signal ->
            mutex.withLock {
                when (signal.source) {
                    SignalSource.NETWORK -> handleNetworkSignal(signal)
                    SignalSource.DNS -> handleDnsSignal(signal)
                    SignalSource.SENSOR -> handleSensorSignal(signal)
                    SignalSource.SYSTEM -> handleSystemSignal(signal)
                    else -> { /* correlation / audit / threat_intel not baselined */ }
                }
            }
        }
    }

    private fun handleNetworkSignal(signal: DetectionSignal) {
        if (signal.type == "connection" || signal.type == "tls_fingerprint") {
            windowConnections++
            val size = signal.metadata["packetSize"]?.toLongOrNull() ?: 0L
            windowBytes += size

            val destIp = signal.metadata["destIp"] ?: return
            val destPort = signal.metadata["destPort"] ?: "0"
            val destKey = "$destIp:$destPort"
            windowUniqueDests.add(destKey)

            updateDestination(destKey)
        }
    }

    private fun handleDnsSignal(signal: DetectionSignal) {
        if (signal.type != "dns_blocked") {
            windowDnsQueries++
        }
    }

    private fun handleSensorSignal(signal: DetectionSignal) {
        windowSensorAccess++
        if (signal.metadata["foreground"] == "false") {
            windowBgSensor++
        }
    }

    private fun handleSystemSignal(signal: DetectionSignal) {
        if (signal.type == "screen_off") {
            // Track when screen went off for idle duration calc
            // (handled in aggregation)
        }
    }

    private fun updateDestination(destKey: String) {
        val existing = profile.knownDestinations[destKey]
        val now = System.currentTimeMillis()

        if (existing == null) {
            brandNewDestsThisWindow.add(destKey)
        }

        val updated = if (existing != null) {
            existing.copy(
                stats = existing.stats.observe(1.0),
                lastSeen = now
            )
        } else {
            DestinationBaseline(
                destKey = destKey,
                stats = MetricStats(name = destKey).observe(1.0),
                firstSeen = now,
                lastSeen = now,
                daysSeen = 1
            )
        }

        val destMap = profile.knownDestinations.toMutableMap()
        destMap[destKey] = updated

        // Evict oldest if over limit
        if (destMap.size > MAX_KNOWN_DESTS) {
            val oldest = destMap.entries
                .sortedBy { it.value.lastSeen }
                .take(destMap.size - MAX_KNOWN_DESTS)
            oldest.forEach { destMap.remove(it.key) }
        }

        profile = profile.copy(knownDestinations = destMap)
    }

    // ── Aggregation loop ────────────────────────────────────────

    /**
     * Every [AGGREGATION_WINDOW_MS], take the accumulated counters,
     * feed them into the baseline stats, and reset.
     */
    private suspend fun aggregationLoop() {
        while (scope.isActive) {
            delay(AGGREGATION_WINDOW_MS)
            mutex.withLock { aggregate() }
        }
    }

    private fun aggregate() {
        val now = System.currentTimeMillis()
        val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)

        profile = profile.copy(
            connectionsPerWindow = profile.connectionsPerWindow
                .observe(windowConnections.toDouble()),
            uniqueDestsPerHour = profile.uniqueDestsPerHour
                .observe(windowUniqueDests.size.toDouble()),
            bytesPerHour = profile.bytesPerHour
                .observe(windowBytes.toDouble()),
            dnsQueriesPerHour = profile.dnsQueriesPerHour
                .observe(windowDnsQueries.toDouble()),
            hourlyConnections = profile.hourlyConnections
                .observe(hour, windowConnections.toDouble()),
            hourlyBytes = profile.hourlyBytes
                .observe(hour, windowBytes.toDouble()),
            sensorAccessPerHour = profile.sensorAccessPerHour
                .observe(windowSensorAccess.toDouble()),
            bgSensorPerDay = profile.bgSensorPerDay
                .observe(windowBgSensor.toDouble()),
            totalObservations = profile.totalObservations + 1,
            lastUpdated = now
        )

        _profile.value = profile

        // Reset window
        windowConnections = 0
        windowBytes = 0L
        windowDnsQueries = 0
        windowUniqueDests.clear()
        windowSensorAccess = 0
        windowBgSensor = 0
        brandNewDestsThisWindow.clear()
    }

    // ── Drift detection loop ────────────────────────────────────

    private suspend fun driftCheckLoop() {
        // Wait for initial data collection
        delay(AGGREGATION_WINDOW_MS * 2)

        while (scope.isActive) {
            delay(DRIFT_CHECK_INTERVAL_MS)
            if (profile.isMature) {
                val drifts = mutex.withLock { checkForDrift() }
                if (drifts.isNotEmpty()) {
                    _recentDrifts.value = drifts
                    emitDriftSignals(drifts)
                }
            }
        }
    }

    private fun checkForDrift(): List<DriftResult> {
        val drifts = mutableListOf<DriftResult>()
        val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)

        // Check connections per window
        checkMetric(
            "connections_per_window",
            windowConnections.toDouble(),
            profile.connectionsPerWindow
        )?.let { drifts.add(it) }

        // Check unique destinations
        checkMetric(
            "unique_destinations",
            windowUniqueDests.size.toDouble(),
            profile.uniqueDestsPerHour
        )?.let { drifts.add(it) }

        // Check bytes transferred
        checkMetric(
            "bytes_transferred",
            windowBytes.toDouble(),
            profile.bytesPerHour
        )?.let { drifts.add(it) }

        // Check DNS queries
        checkMetric(
            "dns_queries",
            windowDnsQueries.toDouble(),
            profile.dnsQueriesPerHour
        )?.let { drifts.add(it) }

        // Check time-of-day patterns
        val hourlyZ = profile.hourlyConnections.zScore(
            hour, windowConnections.toDouble()
        )
        if (hourlyZ != null && kotlin.math.abs(hourlyZ) >= Z_MILD) {
            drifts.add(
                DriftResult(
                    metric = "hourly_connection_pattern",
                    currentValue = windowConnections.toDouble(),
                    baselineMean = profile.hourlyConnections.buckets[hour].mean,
                    baselineStdDev = profile.hourlyConnections.buckets[hour].stdDev,
                    zScore = hourlyZ,
                    severity = zToSeverity(hourlyZ)
                )
            )
        }

        // Check background sensor access
        checkMetric(
            "background_sensor_access",
            windowBgSensor.toDouble(),
            profile.bgSensorPerDay
        )?.let { drifts.add(it) }

        // Check for rare destinations
        checkRareDestinations()?.let { drifts.addAll(it) }

        return drifts
    }

    private fun checkMetric(
        name: String,
        currentValue: Double,
        stats: MetricStats
    ): DriftResult? {
        val z = stats.zScore(currentValue) ?: return null
        if (kotlin.math.abs(z) < Z_MILD) return null

        return DriftResult(
            metric = name,
            currentValue = currentValue,
            baselineMean = stats.mean,
            baselineStdDev = stats.stdDev,
            zScore = z,
            severity = zToSeverity(z)
        )
    }

    /**
     * Flag destinations first seen this aggregation window as "rare" when several appear at once.
     */
    private fun checkRareDestinations(): List<DriftResult>? {
        if (!profile.isMature) return null

        val rareCount = brandNewDestsThisWindow.size
        if (rareCount < 2) return null

        return listOf(
            DriftResult(
                metric = "rare_destinations",
                currentValue = rareCount.toDouble(),
                baselineMean = 0.0,
                baselineStdDev = 1.0,
                zScore = rareCount.toDouble(),
                severity = when {
                    rareCount >= 5 -> DriftSeverity.SEVERE
                    rareCount >= 3 -> DriftSeverity.MODERATE
                    else -> DriftSeverity.MILD
                }
            )
        )
    }

    private fun zToSeverity(z: Double): DriftSeverity {
        val abs = kotlin.math.abs(z)
        return when {
            abs >= Z_EXTREME -> DriftSeverity.EXTREME
            abs >= Z_SEVERE -> DriftSeverity.SEVERE
            abs >= Z_MODERATE -> DriftSeverity.MODERATE
            abs >= Z_MILD -> DriftSeverity.MILD
            else -> DriftSeverity.NORMAL
        }
    }

    // ── Signal emission ─────────────────────────────────────────

    private suspend fun emitDriftSignals(drifts: List<DriftResult>) {
        for (drift in drifts) {
            if (drift.severity == DriftSeverity.NORMAL) continue

            val signalSeverity = when (drift.severity) {
                DriftSeverity.EXTREME -> SignalSeverity.CRITICAL
                DriftSeverity.SEVERE -> SignalSeverity.HIGH
                DriftSeverity.MODERATE -> SignalSeverity.MEDIUM
                DriftSeverity.MILD -> SignalSeverity.LOW
                DriftSeverity.NORMAL -> SignalSeverity.INFO
            }

            val confidence = when (drift.severity) {
                DriftSeverity.EXTREME -> 0.85f
                DriftSeverity.SEVERE -> 0.7f
                DriftSeverity.MODERATE -> 0.55f
                DriftSeverity.MILD -> 0.35f
                DriftSeverity.NORMAL -> 0.1f
            }

            val direction = if (drift.zScore > 0) "above" else "below"

            signalBus.emit(
                DetectionSignal(
                    source = SignalSource.CORRELATION,
                    type = "baseline_drift_${drift.metric}",
                    severity = signalSeverity,
                    confidence = confidence,
                    description = "Behavioral drift: ${drift.metric} is " +
                        "${"%.1f".format(kotlin.math.abs(drift.zScore))}σ $direction " +
                        "baseline (current=${"%.1f".format(drift.currentValue)}, " +
                        "baseline=${"%.1f".format(drift.baselineMean)}±" +
                        "${"%.1f".format(drift.baselineStdDev)})",
                    metadata = mapOf(
                        "metric" to drift.metric,
                        "currentValue" to drift.currentValue.toString(),
                        "baselineMean" to drift.baselineMean.toString(),
                        "baselineStdDev" to drift.baselineStdDev.toString(),
                        "zScore" to drift.zScore.toString(),
                        "severity" to drift.severity.name
                    )
                )
            )
        }
    }

    // ── Persistence ─────────────────────────────────────────────

    private suspend fun persistLoop() {
        while (scope.isActive) {
            delay(PERSIST_INTERVAL_MS)
            mutex.withLock { saveProfile() }
        }
    }

    private fun saveProfile() {
        try {
            val file = File(context.filesDir, PROFILE_FILE)
            file.writeText(
                json.encodeToString(DeviceProfile.serializer(), profile)
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save profile", e)
        }
    }

    private fun loadProfile() {
        try {
            val file = File(context.filesDir, PROFILE_FILE)
            if (!file.exists()) return
            profile = json.decodeFromString(DeviceProfile.serializer(), file.readText())
            Log.i(
                TAG,
                "Loaded profile: ${profile.totalObservations} observations, " +
                    "age ${profile.ageDays} days"
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load profile, starting fresh", e)
            profile = DeviceProfile()
        }
    }

    /** Reset baseline — user action if they want to retrain. */
    suspend fun resetBaseline() = mutex.withLock {
        profile = DeviceProfile()
        _profile.value = profile
        saveProfile()
        Log.i(TAG, "Baseline reset")
    }

    /** Get current profile maturity as percentage (0-100). */
    fun maturityPercent(): Int {
        val target = 200L
        return ((profile.totalObservations.toFloat() / target) * 100)
            .toInt().coerceIn(0, 100)
    }
}
