package com.networkguard.research.baseline.model

import kotlinx.serialization.Serializable

/**
 * Statistical summary of a single metric over a time window.
 * Used for z-score drift detection.
 */
@Serializable
data class MetricStats(
    val name: String,
    val count: Long = 0,
    val sum: Double = 0.0,
    val sumSquares: Double = 0.0,
    val min: Double = Double.MAX_VALUE,
    /** Use -Inf so first [observe] sets a real maximum (including negative values). */
    val max: Double = Double.NEGATIVE_INFINITY,
    val lastUpdated: Long = 0
) {
    val mean: Double get() = if (count > 0) sum / count else 0.0

    val variance: Double
        get() {
            if (count < 2) return 0.0
            return (sumSquares / count) - (mean * mean)
        }

    val stdDev: Double get() = kotlin.math.sqrt(variance.coerceAtLeast(0.0))

    /**
     * Z-score: how many standard deviations [value] is from the mean.
     * Returns null if insufficient data (< 10 samples) or zero stddev.
     */
    fun zScore(value: Double): Double? {
        if (count < 10) return null
        val sd = stdDev
        if (sd < 0.001) return if (kotlin.math.abs(value - mean) < 0.001) 0.0 else null
        return (value - mean) / sd
    }

    /** Add a new observation, returning updated stats. */
    fun observe(value: Double): MetricStats = copy(
        count = count + 1,
        sum = sum + value,
        sumSquares = sumSquares + (value * value),
        min = minOf(min, value),
        max = maxOf(max, value),
        lastUpdated = System.currentTimeMillis()
    )
}

/**
 * Hourly bucket for time-of-day profiling.
 * Index 0 = midnight–1am, 23 = 11pm–midnight.
 */
@Serializable
data class HourlyProfile(
    val buckets: List<MetricStats> = List(24) { MetricStats(name = "hour_$it") }
) {
    fun observe(hour: Int, value: Double): HourlyProfile {
        val h = hour.coerceIn(0, 23)
        val updated = buckets.toMutableList()
        updated[h] = updated[h].observe(value)
        return copy(buckets = updated)
    }

    fun zScore(hour: Int, value: Double): Double? {
        val h = hour.coerceIn(0, 23)
        return buckets[h].zScore(value)
    }
}

/**
 * Per-destination baseline — tracks normal connection frequency.
 */
@Serializable
data class DestinationBaseline(
    val destKey: String,   // "ip:port"
    val stats: MetricStats = MetricStats(name = destKey),
    val firstSeen: Long = System.currentTimeMillis(),
    val lastSeen: Long = System.currentTimeMillis(),
    val daysSeen: Int = 0
)

/**
 * Complete device behavioral profile.
 */
@Serializable
data class DeviceProfile(
    val version: Int = 1,
    val createdAt: Long = System.currentTimeMillis(),
    val lastUpdated: Long = System.currentTimeMillis(),

    // ── Network baselines ───────────────────────────────────
    /** Connections per 5-minute window. */
    val connectionsPerWindow: MetricStats = MetricStats(name = "conn_per_5min"),
    /** Unique destinations per hour. */
    val uniqueDestsPerHour: MetricStats = MetricStats(name = "unique_dests_per_hour"),
    /** Bytes transferred per hour. */
    val bytesPerHour: MetricStats = MetricStats(name = "bytes_per_hour"),
    /** DNS queries per hour. */
    val dnsQueriesPerHour: MetricStats = MetricStats(name = "dns_per_hour"),
    /** Connections by time of day. */
    val hourlyConnections: HourlyProfile = HourlyProfile(),
    /** Bytes by time of day. */
    val hourlyBytes: HourlyProfile = HourlyProfile(),

    // ── Sensor baselines ────────────────────────────────────
    /** Sensor access events per hour. */
    val sensorAccessPerHour: MetricStats = MetricStats(name = "sensor_per_hour"),
    /** Background sensor access per day. */
    val bgSensorPerDay: MetricStats = MetricStats(name = "bg_sensor_per_day"),

    // ── System baselines ────────────────────────────────────
    /** Screen-off duration average (ms). */
    val screenOffDuration: MetricStats = MetricStats(name = "screen_off_ms"),
    /** Idle-period network activity (connections while screen off). */
    val idleConnections: MetricStats = MetricStats(name = "idle_connections"),

    // ── Known destinations ──────────────────────────────────
    /** Top destinations — used for "rare destination" detection. */
    val knownDestinations: Map<String, DestinationBaseline> = emptyMap(),

    // ── Profile maturity ────────────────────────────────────
    val totalObservations: Long = 0
) {
    /** Profile is considered mature after this many observations. */
    val isMature: Boolean get() = totalObservations >= 200

    /** Days since profile creation. */
    val ageDays: Int
        get() = ((System.currentTimeMillis() - createdAt) / (24 * 60 * 60 * 1000L)).toInt()
}

/**
 * Result of a drift check.
 */
data class DriftResult(
    val metric: String,
    val currentValue: Double,
    val baselineMean: Double,
    val baselineStdDev: Double,
    val zScore: Double,
    val severity: DriftSeverity
)

enum class DriftSeverity {
    NORMAL,     // |z| < 2
    MILD,       // 2 <= |z| < 3
    MODERATE,   // 3 <= |z| < 4
    SEVERE,     // 4 <= |z| < 5
    EXTREME     // |z| >= 5
}
