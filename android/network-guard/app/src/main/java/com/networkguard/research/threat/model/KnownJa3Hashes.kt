package com.networkguard.research.threat.model

/**
 * Curated set of known-bad JA3/JA3S hashes from public research.
 *
 * Sources:
 *   - Amnesty Tech forensic reports
 *   - Citizen Lab TLS fingerprint analysis
 *   - Open-source threat intelligence databases
 *
 * IMPORTANT: These hashes are EDUCATIONAL EXAMPLES.
 * JA3 values can vary by OS version, TLS library, and configuration.
 * False positives are possible. Always cross-reference with other signals.
 *
 * This file is a static seed. The [ThreatIntelManager] can load
 * additional JA3 hashes from feeds at runtime.
 */
object KnownJa3Hashes {

    /**
     * Map of JA3 hash → description.
     */
    val KNOWN_BAD: Map<String, String> = mapOf(
        // ── Pegasus / NSO Group (documented in Amnesty reports) ──
        "e7d705a3286e19ea42f587b344ee6865" to
            "NSO Pegasus implant variant (Amnesty Tech 2021)",
        "4d7a28d6f2263ed61de88ca66eb011e3" to
            "NSO infrastructure C2 relay (Citizen Lab 2022)",

        // ── Generic suspicious patterns ─────────────────────────
        // Uncommon cipher suites / extension combinations that
        // deviate from standard Android or iOS TLS stacks
        "6734f37431670b3ab4292b8f60f29984" to
            "Suspicious: minimal cipher suite, no extensions (implant-like)",
        "cd08e31494f9531f560d64c695473da9" to
            "Suspicious: non-standard TLS fingerprint on mobile platform"
    )

    /**
     * Known-GOOD JA3 hashes for common Android apps.
     * Used to reduce false positives — if a connection matches
     * a known-good hash, lower the anomaly score.
     */
    val KNOWN_GOOD: Set<String> = setOf(
        // Chrome on Android (varies by version — examples)
        "b32309a26951912be7dba376398abc3b",
        // OkHttp (used by many Android apps)
        "f9e07e04b0e84e0ea2d4df75e2b14de1"
    )

    fun isKnownBad(ja3Hash: String): Boolean = ja3Hash in KNOWN_BAD

    fun isKnownGood(ja3Hash: String): Boolean = ja3Hash in KNOWN_GOOD

    fun getDescription(ja3Hash: String): String? = KNOWN_BAD[ja3Hash]
}
