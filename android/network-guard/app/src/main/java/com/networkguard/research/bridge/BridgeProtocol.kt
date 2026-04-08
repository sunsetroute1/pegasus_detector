package com.networkguard.research.bridge

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * ADB Bridge Protocol — line-delimited JSON over TCP socket.
 *
 * Desktop connects via:  adb forward tcp:38862 tcp:38862
 * Then opens TCP to localhost:38862
 *
 * Request:  { "id": "<uuid>", "cmd": "<COMMAND>", "params": { ... } }\n
 * Response: { "id": "<uuid>", "status": "ok"|"error", "data": { ... } }\n
 *
 * Supported commands (v1):
 *   PING                 → pong + version info
 *   GET_STATUS           → VPN state, risk level, kill switch, uptime
 *   GET_SIGNALS          → recent detection signals (optional: since=epoch)
 *   GET_AUDIT            → latest audit result
 *   TRIGGER_AUDIT        → run audit, return result
 *   TRIGGER_SNAPSHOT     → create forensic snapshot, return filename
 *   GET_SNAPSHOT_LIST    → list available snapshots
 *   PULL_SNAPSHOT        → base64-encoded snapshot ZIP (param: filename)
 *   PUSH_BLOCKLIST       → add domains to blocklist (param: domains csv)
 *   GET_BLOCKLIST_STATS  → blocklist size + last update
 *   SET_KILL_SWITCH      → enable/disable (param: enabled)
 *   SET_VPN_MODE         → simple/full (param: mode)
 *   GET_BASELINE         → baseline maturity + profile summary
 *   RESET_BASELINE       → clear baseline data
 *   REFRESH_FEEDS        → trigger threat feed refresh
 *   SUBSCRIBE            → stream signals in real-time until UNSUBSCRIBE
 *   UNSUBSCRIBE          → stop streaming
 */
object BridgeProtocol {
    const val VERSION = 1
    const val PORT = 38862
    const val APP_VERSION = "GraphBurn/3.0.0-research"

    val json = kotlinx.serialization.json.Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = false
    }
}

@Serializable
data class BridgeRequest(
    val id: String,
    val cmd: String,
    val params: Map<String, String> = emptyMap()
)

@Serializable
data class BridgeResponse(
    val id: String,
    val status: String,
    val cmd: String,
    val data: JsonElement = JsonObject(emptyMap()),
    val error: String? = null,
    val ts: Long = System.currentTimeMillis()
) {
    companion object {
        fun ok(request: BridgeRequest, data: JsonElement): BridgeResponse =
            BridgeResponse(
                id = request.id,
                status = "ok",
                cmd = request.cmd,
                data = data
            )

        fun error(request: BridgeRequest, message: String): BridgeResponse =
            BridgeResponse(
                id = request.id,
                status = "error",
                cmd = request.cmd,
                error = message
            )

        fun event(cmd: String, data: JsonElement): BridgeResponse =
            BridgeResponse(
                id = "event",
                status = "ok",
                cmd = cmd,
                data = data
            )
    }
}

enum class BridgeCommand {
    PING,
    GET_STATUS,
    GET_SIGNALS,
    GET_AUDIT,
    TRIGGER_AUDIT,
    TRIGGER_SNAPSHOT,
    GET_SNAPSHOT_LIST,
    PULL_SNAPSHOT,
    PUSH_BLOCKLIST,
    GET_BLOCKLIST_STATS,
    SET_KILL_SWITCH,
    SET_VPN_MODE,
    GET_BASELINE,
    RESET_BASELINE,
    REFRESH_FEEDS,
    SUBSCRIBE,
    UNSUBSCRIBE;

    companion object {
        fun fromString(s: String): BridgeCommand? = try {
            valueOf(s.uppercase())
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}

fun buildJsonData(vararg pairs: Pair<String, Any?>): JsonElement = buildJsonObject {
    pairs.forEach { (key, value) ->
        when (value) {
            is String -> put(key, value)
            is Number -> put(key, value)
            is Boolean -> put(key, value)
            is JsonElement -> put(key, value)
            null -> put(key, JsonPrimitive("null"))
            else -> put(key, value.toString())
        }
    }
}
