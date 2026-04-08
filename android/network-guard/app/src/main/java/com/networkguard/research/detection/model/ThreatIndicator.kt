package com.networkguard.research.detection.model

/**
 * Structured event types produced by monitors and consumed by the
 * detection engine. Monitors convert them into [DetectionSignal] when criteria match.
 */

data class ConnectionMetadata(
    val timestamp: Long,
    val srcIp: String,
    val srcPort: Int,
    val destIp: String,
    val destPort: Int,
    val protocol: TransportProtocol,
    val packetSize: Int,
    val ja3Hash: String? = null,
    val ja4Hash: String? = null,
    val sniHostname: String? = null,
    val direction: Direction = Direction.OUTBOUND
)

enum class TransportProtocol(val ipProto: Int) {
    TCP(6), UDP(17), OTHER(0)
}

enum class Direction { INBOUND, OUTBOUND }

data class SensorAccessEvent(
    val timestamp: Long,
    val sensorType: SensorType,
    val packageName: String,
    val durationMs: Long? = null,
    val foreground: Boolean
)

enum class SensorType {
    MICROPHONE, CAMERA, FINE_LOCATION, COARSE_LOCATION, BODY_SENSORS
}

data class SystemEvent(
    val timestamp: Long,
    val type: SystemEventType,
    val metadata: Map<String, String> = emptyMap()
)

enum class SystemEventType {
    SCREEN_ON,
    SCREEN_OFF,
    USER_PRESENT,
    NOTIFICATION_POSTED,
    PUSH_RECEIVED,
    BOOT_COMPLETED,
    NETWORK_CONNECTED,
    NETWORK_DISCONNECTED,
    PACKAGE_INSTALLED,
    PACKAGE_REMOVED,
    POWER_CONNECTED,
    POWER_DISCONNECTED
}

/**
 * Aggregated per-destination stats over a rolling window.
 */
data class DestinationProfile(
    val destIp: String,
    val destPort: Int,
    val connectionTimestamps: List<Long>,
    val packetSizes: List<Int>,
    val totalBytes: Long,
    val ja3Hashes: Set<String>,
    val sniHostnames: Set<String>
) {
    val meanIntervalMs: Double
        get() {
            if (connectionTimestamps.size < 2) return Double.MAX_VALUE
            val sorted = connectionTimestamps.sorted()
            val intervals = sorted.zipWithNext { a, b -> (b - a).toDouble() }
            return intervals.average()
        }

    val intervalStdDev: Double
        get() {
            if (connectionTimestamps.size < 3) return Double.MAX_VALUE
            val sorted = connectionTimestamps.sorted()
            val intervals = sorted.zipWithNext { a, b -> (b - a).toDouble() }
            val mean = intervals.average()
            val variance = intervals.map { (it - mean) * (it - mean) }.average()
            return kotlin.math.sqrt(variance)
        }

    val intervalCv: Double
        get() {
            val mean = meanIntervalMs
            if (mean == 0.0 || mean == Double.MAX_VALUE) return Double.MAX_VALUE
            return intervalStdDev / mean
        }

    val connectionCount: Int get() = connectionTimestamps.size
}
