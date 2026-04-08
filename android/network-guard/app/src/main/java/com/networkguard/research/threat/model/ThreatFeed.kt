package com.networkguard.research.threat.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * A threat intelligence feed source.
 */
@Serializable
data class ThreatFeed(
    val id: String,
    val name: String,
    val url: String,
    val format: FeedFormat = FeedFormat.NETWORK_GUARD_JSON,
    val enabled: Boolean = true,
    /** Last successful fetch epoch ms. */
    val lastFetchMs: Long = 0,
    /** How many IOCs came from this feed. */
    val iocCount: Int = 0,
    /** Attribution / credit. */
    val attribution: String = ""
)

@Serializable
enum class FeedFormat {
    /** Our native JSON: { version, ips, domains, ja3Hashes, ... } */
    @SerialName("network_guard_json")
    NETWORK_GUARD_JSON,
    /** Amnesty MVT STIX2 indicators (simplified parser). */
    @SerialName("mvt_stix2")
    MVT_STIX2,
    /** Plain text — one IOC per line. */
    @SerialName("plain_text")
    PLAIN_TEXT
}

/**
 * Extended IOC model — richer than the basic blocklist.
 */
@Serializable
data class ThreatIndicatorEntry(
    val type: IndicatorType,
    val value: String,
    val source: String = "",
    val description: String = "",
    val confidence: Float = 0.8f,
    val firstSeen: Long = 0,
    val lastSeen: Long = 0,
    /** CVE or campaign identifier if known. */
    val campaign: String = "",
    val tags: List<String> = emptyList()
)

@Serializable
enum class IndicatorType {
    @SerialName("ipv4") IPV4,
    @SerialName("ipv6") IPV6,
    @SerialName("domain") DOMAIN,
    @SerialName("ja3") JA3_HASH,
    @SerialName("ja3s") JA3S_HASH,
    @SerialName("sha256") FILE_HASH,
    @SerialName("url") URL,
    @SerialName("asn") ASN
}

/**
 * Extended feed response format.
 */
@Serializable
data class ThreatFeedResponse(
    val version: Int = 1,
    val generated: Long = 0,
    val source: String = "",
    val indicators: List<ThreatIndicatorEntry> = emptyList(),
    // Backward compatible with basic blocklist
    val ips: List<String> = emptyList(),
    val domains: List<String> = emptyList(),
    @SerialName("ja3_hashes")
    val ja3Hashes: List<String> = emptyList(),
    val asns: List<String> = emptyList(),
    @SerialName("_comment")
    val comment: List<String>? = null
)
