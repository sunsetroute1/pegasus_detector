package com.networkguard.research.threat

import android.content.Context
import android.util.Log
import com.networkguard.research.detection.SignalBus
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import com.networkguard.research.threat.model.FeedFormat
import com.networkguard.research.threat.model.IndicatorType
import com.networkguard.research.threat.model.ThreatFeed
import com.networkguard.research.threat.model.ThreatFeedResponse
import com.networkguard.research.threat.model.ThreatIndicatorEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Manages threat intelligence feeds, on-device IOC cache, and
 * provides lookup APIs for other components.
 *
 * Design principles:
 *   - NO automatic background fetching. All fetches are user-initiated.
 *   - IOCs are cached to internal storage as JSON.
 *   - Multiple feed sources can be registered.
 *   - Lookup is O(1) via HashSet for all indicator types.
 *   - Emits THREAT_INTEL signals when matches are found.
 *
 * Supported feed formats:
 *   - Network Guard JSON (native)
 *   - Plain text (one IOC per line)
 *   - MVT STIX2 (simplified extraction of indicators)
 *
 * Built-in feed sources (user must explicitly fetch):
 *   - Citizen Lab (when they publish IOC lists)
 *   - Amnesty Tech MVT indicators
 *   - Google TAG (when published)
 */
class ThreatIntelManager(
    private val context: Context,
    private val signalBus: SignalBus
) {
    companion object {
        private const val TAG = "ThreatIntel"
        private const val CACHE_DIR = "threat_intel"
        private const val FEEDS_FILE = "feeds.json"
        private const val INDICATORS_FILE = "indicators.json"
        private const val FETCH_TIMEOUT_MS = 20_000

        /** Built-in feed sources. URLs are placeholders — user configures. */
        val DEFAULT_FEEDS = listOf(
            ThreatFeed(
                id = "amnesty_mvt",
                name = "Amnesty Tech MVT Indicators",
                url = "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2024-12-19_cellebrite/indicators.json",
                format = FeedFormat.NETWORK_GUARD_JSON,
                attribution = "Amnesty International Security Lab"
            ),
            ThreatFeed(
                id = "citizenlab_paragon",
                name = "Citizen Lab Paragon IOCs",
                url = "",  // User must provide URL when available
                format = FeedFormat.NETWORK_GUARD_JSON,
                attribution = "Citizen Lab, University of Toronto"
            ),
            ThreatFeed(
                id = "custom_1",
                name = "Custom Feed",
                url = "",
                format = FeedFormat.NETWORK_GUARD_JSON,
                enabled = false,
                attribution = "User-configured"
            )
        )
    }

    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        isLenient = true
    }
    private val mutex = Mutex()

    // ── In-memory lookup sets (O(1) per query) ──────────────────

    private val _blockedIps = mutableSetOf<String>()
    private val _blockedDomains = mutableSetOf<String>()
    private val _blockedJa3 = mutableSetOf<String>()
    private val _blockedAsns = mutableSetOf<String>()

    // Full indicator entries (for detail/provenance)
    private val _allIndicators = mutableListOf<ThreatIndicatorEntry>()

    // ── Observable state ────────────────────────────────────────

    private val _feeds = MutableStateFlow<List<ThreatFeed>>(DEFAULT_FEEDS)
    val feeds: StateFlow<List<ThreatFeed>> = _feeds.asStateFlow()

    private val _indicatorCount = MutableStateFlow(0)
    val indicatorCount: StateFlow<Int> = _indicatorCount.asStateFlow()

    private val _lastUpdateMs = MutableStateFlow(0L)
    val lastUpdateMs: StateFlow<Long> = _lastUpdateMs.asStateFlow()

    private val _updateStatus = MutableStateFlow<UpdateStatus>(UpdateStatus.Idle)
    val updateStatus: StateFlow<UpdateStatus> = _updateStatus.asStateFlow()

    sealed class UpdateStatus {
        object Idle : UpdateStatus()
        data class Fetching(val feedName: String) : UpdateStatus()
        data class Success(val feedName: String, val count: Int) : UpdateStatus()
        data class Error(val feedName: String, val message: String) : UpdateStatus()
    }

    // ── Initialization ──────────────────────────────────────────

    /**
     * Load cached feeds and indicators from disk.
     * Call from Application.onCreate.
     */
    suspend fun initialize() = mutex.withLock {
        loadFeedsFromDisk()
        loadIndicatorsFromDisk()
        rebuildLookupSets()
        Log.i(
            TAG,
            "Initialized: ${_allIndicators.size} indicators, " +
                "${_blockedIps.size} IPs, ${_blockedDomains.size} domains, " +
                "${_blockedJa3.size} JA3 hashes"
        )
    }

    // ── Lookup APIs (called from hot paths) ─────────────────────

    fun isIpBlocked(ip: String): Boolean = ip in _blockedIps

    fun isDomainBlocked(domain: String): Boolean {
        val lower = domain.lowercase()
        if (lower in _blockedDomains) return true
        // Subdomain matching
        val parts = lower.split(".")
        for (i in 1 until parts.size) {
            val parent = parts.subList(i, parts.size).joinToString(".")
            if (parent in _blockedDomains) return true
        }
        return false
    }

    fun isJa3Blocked(hash: String): Boolean = hash.lowercase() in _blockedJa3

    fun isAsnBlocked(asn: String): Boolean = asn in _blockedAsns

    /** Get all blocked IPs (for BlocklistRepository merge). */
    fun getAllBlockedIps(): Set<String> = _blockedIps.toSet()
    fun getAllBlockedDomains(): Set<String> = _blockedDomains.toSet()
    fun getAllBlockedJa3(): Set<String> = _blockedJa3.toSet()

    /**
     * Full lookup — checks IP, domain, and JA3 in one call.
     * Returns matching indicators with provenance.
     */
    fun lookup(
        ip: String? = null,
        domain: String? = null,
        ja3Hash: String? = null
    ): List<ThreatIndicatorEntry> {
        val matches = mutableListOf<ThreatIndicatorEntry>()
        for (indicator in _allIndicators) {
            when (indicator.type) {
                IndicatorType.IPV4, IndicatorType.IPV6 -> {
                    if (ip != null && indicator.value == ip) matches.add(indicator)
                }
                IndicatorType.DOMAIN -> {
                    if (domain != null && isDomainMatch(domain, indicator.value)) {
                        matches.add(indicator)
                    }
                }
                IndicatorType.JA3_HASH -> {
                    if (ja3Hash != null &&
                        indicator.value.equals(ja3Hash, ignoreCase = true)
                    ) {
                        matches.add(indicator)
                    }
                }
                else -> { /* other types not checked in hot path */ }
            }
        }
        return matches
    }

    /**
     * Emit a THREAT_INTEL signal when a match is found.
     * Called by NetworkMonitor or other components.
     */
    suspend fun emitMatchSignal(
        matchType: String,
        matchValue: String,
        indicators: List<ThreatIndicatorEntry>
    ) {
        if (indicators.isEmpty()) return

        val best = indicators.maxByOrNull { it.confidence } ?: return
        val sources = indicators.map { it.source }.distinct().joinToString(", ")

        signalBus.emit(
            DetectionSignal(
                source = SignalSource.THREAT_INTEL,
                type = "ioc_match_$matchType",
                severity = when {
                    best.confidence >= 0.8f -> SignalSeverity.CRITICAL
                    best.confidence >= 0.5f -> SignalSeverity.HIGH
                    else -> SignalSeverity.MEDIUM
                },
                confidence = best.confidence,
                description = "IOC match ($matchType): $matchValue — " +
                    "sources: $sources" +
                    if (best.campaign.isNotBlank()) " [${best.campaign}]" else "",
                metadata = mapOf(
                    "matchType" to matchType,
                    "matchValue" to matchValue,
                    "sources" to sources,
                    "campaign" to best.campaign,
                    "indicatorCount" to indicators.size.toString()
                )
            )
        )
    }

    // ── Feed management ─────────────────────────────────────────

    /** Add or update a feed source. */
    suspend fun addOrUpdateFeed(feed: ThreatFeed) = mutex.withLock {
        val current = _feeds.value.toMutableList()
        val idx = current.indexOfFirst { it.id == feed.id }
        if (idx >= 0) current[idx] = feed else current.add(feed)
        _feeds.value = current
        saveFeedsToDisk()
    }

    /** Remove a feed and its cached indicators. */
    suspend fun removeFeed(feedId: String) = mutex.withLock {
        _feeds.value = _feeds.value.filter { it.id != feedId }
        _allIndicators.removeAll { it.source == feedId }
        rebuildLookupSets()
        saveFeedsToDisk()
        saveIndicatorsToDisk()
    }

    // ── Fetch (user-initiated only) ─────────────────────────────

    /**
     * Fetch a single feed. ONLY called on explicit user action.
     * Network I/O runs outside [mutex] so the lock is not held across suspend.
     */
    suspend fun fetchFeed(feedId: String): Result<Int> {
        val feed = mutex.withLock {
            _feeds.value.find { it.id == feedId }
        } ?: return Result.failure(Exception("Feed not found: $feedId"))

        if (feed.url.isBlank()) {
            return Result.failure(Exception("Feed URL is empty"))
        }

        val feedName = feed.name
        mutex.withLock { _updateStatus.value = UpdateStatus.Fetching(feedName) }

        return try {
            val raw = downloadContent(feed.url)
            val indicators = parseFeed(raw, feed.format, feed.id)

            mutex.withLock {
                _allIndicators.removeAll { it.source == feed.id }
                _allIndicators.addAll(indicators)
                rebuildLookupSets()

                val updatedFeed = feed.copy(
                    lastFetchMs = System.currentTimeMillis(),
                    iocCount = indicators.size
                )
                val feedList = _feeds.value.toMutableList()
                val idx = feedList.indexOfFirst { it.id == feedId }
                if (idx >= 0) feedList[idx] = updatedFeed
                _feeds.value = feedList

                saveFeedsToDisk()
                saveIndicatorsToDisk()

                _lastUpdateMs.value = System.currentTimeMillis()
                _indicatorCount.value = _allIndicators.size
                _updateStatus.value = UpdateStatus.Success(feedName, indicators.size)
            }

            Log.i(TAG, "Fetched ${indicators.size} indicators from $feedName")
            Result.success(indicators.size)
        } catch (e: Exception) {
            Log.e(TAG, "Fetch failed for $feedName", e)
            mutex.withLock {
                _updateStatus.value = UpdateStatus.Error(feedName, e.message ?: "Unknown error")
            }
            Result.failure(e)
        }
    }

    /** Fetch all enabled feeds sequentially. */
    suspend fun fetchAllEnabled(): Map<String, Result<Int>> {
        val results = mutableMapOf<String, Result<Int>>()
        val snapshot = mutex.withLock { _feeds.value.toList() }
        for (feed in snapshot) {
            if (feed.enabled && feed.url.isNotBlank()) {
                results[feed.id] = fetchFeed(feed.id)
            }
        }
        return results
    }

    // ── Feed parsing ────────────────────────────────────────────

    private fun parseFeed(
        raw: String,
        format: FeedFormat,
        sourceId: String
    ): List<ThreatIndicatorEntry> {
        return when (format) {
            FeedFormat.NETWORK_GUARD_JSON -> parseNativeJson(raw, sourceId)
            FeedFormat.PLAIN_TEXT -> parsePlainText(raw, sourceId)
            FeedFormat.MVT_STIX2 -> parseStix2Simplified(raw, sourceId)
        }
    }

    private fun parseNativeJson(raw: String, sourceId: String): List<ThreatIndicatorEntry> {
        val response = json.decodeFromString<ThreatFeedResponse>(raw)
        val indicators = mutableListOf<ThreatIndicatorEntry>()

        // Parse structured indicators if present
        indicators.addAll(
            response.indicators.map { it.copy(source = sourceId) }
        )

        // Also parse flat lists for backward compatibility
        for (ip in response.ips) {
            val trimmed = ip.trim()
            if (trimmed.isBlank()) continue
            val type = if (trimmed.contains(':')) IndicatorType.IPV6 else IndicatorType.IPV4
            indicators.add(
                ThreatIndicatorEntry(
                    type = type, value = trimmed, source = sourceId,
                    confidence = 0.8f
                )
            )
        }
        for (domain in response.domains) {
            val trimmed = domain.trim().lowercase()
            if (trimmed.isBlank() || trimmed.endsWith(".invalid")) continue
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.DOMAIN, value = trimmed, source = sourceId,
                    confidence = 0.8f
                )
            )
        }
        for (ja3 in response.ja3Hashes) {
            val trimmed = ja3.trim().lowercase()
            if (trimmed.isBlank()) continue
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.JA3_HASH, value = trimmed, source = sourceId,
                    confidence = 0.7f
                )
            )
        }
        for (asn in response.asns) {
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.ASN, value = asn.trim(), source = sourceId,
                    confidence = 0.6f
                )
            )
        }

        return indicators
    }

    private fun parsePlainText(raw: String, sourceId: String): List<ThreatIndicatorEntry> {
        val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        val ja3Regex = Regex("^[a-f0-9]{32}$")
        return raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.startsWith("#") && !it.startsWith("//") }
            .map { line ->
                val lower = line.lowercase()
                val type = when {
                    lower.matches(ipv4Regex) -> IndicatorType.IPV4
                    lower.contains(':') && !lower.contains('.') -> IndicatorType.IPV6
                    lower.matches(ja3Regex) -> IndicatorType.JA3_HASH
                    line.matches(Regex("^AS\\d+$", RegexOption.IGNORE_CASE)) -> IndicatorType.ASN
                    else -> IndicatorType.DOMAIN
                }
                val value = when (type) {
                    IndicatorType.ASN -> line.trim()
                    else -> lower
                }
                ThreatIndicatorEntry(
                    type = type, value = value, source = sourceId,
                    confidence = 0.7f
                )
            }
            .toList()
    }

    /**
     * Simplified STIX2 parser — extracts indicator patterns.
     * Real STIX2 is complex; we extract the pattern field values.
     *
     * Example pattern: "[ipv4-addr:value = '1.2.3.4']"
     */
    private fun parseStix2Simplified(
        raw: String,
        sourceId: String
    ): List<ThreatIndicatorEntry> {
        val indicators = mutableListOf<ThreatIndicatorEntry>()

        // Simple regex extraction from STIX2 JSON
        val ipv4Pattern = Regex("ipv4-addr:value\\s*=\\s*'([^']+)'")
        val domainPattern = Regex("domain-name:value\\s*=\\s*'([^']+)'")
        val urlPattern = Regex("url:value\\s*=\\s*'([^']+)'")

        for (match in ipv4Pattern.findAll(raw)) {
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.IPV4,
                    value = match.groupValues[1].trim(),
                    source = sourceId,
                    confidence = 0.85f
                )
            )
        }
        for (match in domainPattern.findAll(raw)) {
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.DOMAIN,
                    value = match.groupValues[1].trim().lowercase(),
                    source = sourceId,
                    confidence = 0.85f
                )
            )
        }
        for (match in urlPattern.findAll(raw)) {
            indicators.add(
                ThreatIndicatorEntry(
                    type = IndicatorType.URL,
                    value = match.groupValues[1].trim(),
                    source = sourceId,
                    confidence = 0.85f
                )
            )
        }

        return indicators
    }

    // ── Lookup helpers ──────────────────────────────────────────

    private fun isDomainMatch(query: String, indicator: String): Boolean {
        val q = query.lowercase()
        val ind = indicator.lowercase()
        return q == ind || q.endsWith(".$ind")
    }

    private fun rebuildLookupSets() {
        _blockedIps.clear()
        _blockedDomains.clear()
        _blockedJa3.clear()
        _blockedAsns.clear()

        for (ind in _allIndicators) {
            when (ind.type) {
                IndicatorType.IPV4, IndicatorType.IPV6 -> _blockedIps.add(ind.value)
                IndicatorType.DOMAIN -> _blockedDomains.add(ind.value)
                IndicatorType.JA3_HASH -> _blockedJa3.add(ind.value)
                IndicatorType.ASN -> _blockedAsns.add(ind.value)
                else -> { /* URL, FILE_HASH, JA3S — stored but not in hot-path sets */ }
            }
        }

        _indicatorCount.value = _allIndicators.size
    }

    // ── Network ─────────────────────────────────────────────────

    private suspend fun downloadContent(urlStr: String): String =
        withContext(Dispatchers.IO) {
            val conn = URL(urlStr).openConnection() as HttpURLConnection
            conn.connectTimeout = FETCH_TIMEOUT_MS
            conn.readTimeout = FETCH_TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "NetworkGuardResearch/1.0")

            try {
                if (conn.responseCode != 200) {
                    throw Exception("HTTP ${conn.responseCode}: ${conn.responseMessage}")
                }
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }

    // ── Disk persistence ────────────────────────────────────────

    private fun getCacheDir(): File {
        val dir = File(context.filesDir, CACHE_DIR)
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    private fun saveFeedsToDisk() {
        try {
            val file = File(getCacheDir(), FEEDS_FILE)
            file.writeText(
                json.encodeToString(
                    ListSerializer(ThreatFeed.serializer()),
                    _feeds.value
                )
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save feeds", e)
        }
    }

    private fun loadFeedsFromDisk() {
        try {
            val file = File(getCacheDir(), FEEDS_FILE)
            if (!file.exists()) return
            val loaded = json.decodeFromString(
                ListSerializer(ThreatFeed.serializer()),
                file.readText()
            )
            if (loaded.isNotEmpty()) _feeds.value = loaded
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load feeds", e)
        }
    }

    private fun saveIndicatorsToDisk() {
        try {
            val file = File(getCacheDir(), INDICATORS_FILE)
            file.writeText(
                json.encodeToString(
                    ListSerializer(ThreatIndicatorEntry.serializer()),
                    _allIndicators.toList()
                )
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save indicators", e)
        }
    }

    private fun loadIndicatorsFromDisk() {
        try {
            val file = File(getCacheDir(), INDICATORS_FILE)
            if (!file.exists()) return
            val loaded = json.decodeFromString(
                ListSerializer(ThreatIndicatorEntry.serializer()),
                file.readText()
            )
            _allIndicators.clear()
            _allIndicators.addAll(loaded)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load indicators", e)
        }
    }
}
