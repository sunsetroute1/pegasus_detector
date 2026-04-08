package com.networkguard.research.bridge

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import com.networkguard.research.NetworkGuardApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.encodeToString
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local TCP socket server for ADB bridge communication.
 *
 * Desktop usage:
 *   adb forward tcp:38862 tcp:38862
 *   # then connect to localhost:38862
 *
 * Protocol: newline-delimited JSON. One request → one response per line.
 * SUBSCRIBE command enables real-time signal push on that connection.
 */
class AdbBridgeService : Service() {

    private val tag = "AdbBridge"
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var serverSocket: ServerSocket? = null
    private val running = AtomicBoolean(false)
    private val clients = CopyOnWriteArraySet<ClientSession>()

    private lateinit var handler: BridgeCommandHandler

    override fun onCreate() {
        super.onCreate()
        handler = BridgeCommandHandler(applicationContext, serviceScope)
        startServer()
        startSignalBroadcast()
        Log.i(tag, "ADB Bridge service created on port ${BridgeProtocol.PORT}")
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        running.set(false)
        clients.forEach { it.close() }
        clients.clear()
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        serviceScope.cancel()
        Log.i(tag, "ADB Bridge service destroyed")
        super.onDestroy()
    }

    private fun startServer() {
        running.set(true)
        serviceScope.launch {
            try {
                serverSocket = ServerSocket(BridgeProtocol.PORT).apply {
                    reuseAddress = true
                }
                Log.i(tag, "Listening on port ${BridgeProtocol.PORT}")

                while (running.get()) {
                    try {
                        val socket = serverSocket!!.accept()
                        socket.soTimeout = 0
                        socket.keepAlive = true
                        Log.i(tag, "Client connected: ${socket.remoteSocketAddress}")
                        val session = ClientSession(socket)
                        clients.add(session)
                        launch {
                            handleClient(session)
                        }
                    } catch (_: SocketException) {
                        if (running.get()) Log.w(tag, "Accept interrupted")
                    }
                }
            } catch (e: Exception) {
                Log.e(tag, "Server socket error", e)
            }
        }
    }

    private suspend fun handleClient(session: ClientSession) {
        try {
            val reader = BufferedReader(InputStreamReader(session.socket.inputStream, Charsets.UTF_8))
            val writer = BufferedWriter(OutputStreamWriter(session.socket.outputStream, Charsets.UTF_8))
            session.writer = writer

            val welcome = BridgeResponse.event(
                "WELCOME",
                buildJsonData(
                    "version" to BridgeProtocol.APP_VERSION,
                    "protocol" to BridgeProtocol.VERSION,
                    "commands" to BridgeCommand.entries.joinToString(",") { it.name }
                )
            )
            writeLine(writer, welcome)

            while (running.get() && !session.socket.isClosed) {
                val line = withContext(Dispatchers.IO) {
                    try {
                        reader.readLine()
                    } catch (_: Exception) {
                        null
                    }
                } ?: break

                if (line.isBlank()) continue

                val request = try {
                    BridgeProtocol.json.decodeFromString<BridgeRequest>(line)
                } catch (e: Exception) {
                    val errResp = BridgeResponse(
                        id = "parse_error",
                        status = "error",
                        cmd = "UNKNOWN",
                        data = JsonObject(emptyMap()),
                        error = "Invalid JSON: ${e.message}"
                    )
                    writeLine(writer, errResp)
                    continue
                }

                Log.d(tag, "← ${request.cmd} [${request.id}]")

                when (BridgeCommand.fromString(request.cmd)) {
                    BridgeCommand.SUBSCRIBE -> {
                        session.subscribed = true
                        val resp = handler.handle(request)
                        writeLine(writer, resp)
                        continue
                    }
                    BridgeCommand.UNSUBSCRIBE -> {
                        session.subscribed = false
                        val resp = handler.handle(request)
                        writeLine(writer, resp)
                        continue
                    }
                    else -> { /* fall through */ }
                }

                val response = handler.handle(request)
                writeLine(writer, response)
                Log.d(tag, "→ ${response.status} [${response.id}]")
            }
        } catch (e: Exception) {
            if (running.get()) Log.w(tag, "Client session error", e)
        } finally {
            session.close()
            clients.remove(session)
            Log.i(tag, "Client disconnected. Active: ${clients.size}")
        }
    }

    private fun startSignalBroadcast() {
        serviceScope.launch {
            val app = applicationContext as NetworkGuardApp
            app.detectionOrchestrator.signalBus.signals.collect { signal ->
                val event = BridgeResponse.event(
                    "SIGNAL",
                    buildJsonData(
                        "type" to signal.type,
                        "severity" to signal.severity.name,
                        "source" to signal.source.name,
                        "description" to signal.description,
                        "timestamp" to signal.timestamp
                    )
                )

                val subscribedClients = clients.filter { it.subscribed && !it.socket.isClosed }
                for (session in subscribedClients) {
                    try {
                        session.writer?.let { writeLine(it, event) }
                    } catch (e: Exception) {
                        Log.w(tag, "Failed to push to subscriber", e)
                        session.subscribed = false
                    }
                }
            }
        }
    }

    private suspend fun writeLine(writer: BufferedWriter, response: BridgeResponse) {
        val json = BridgeProtocol.json.encodeToString(response)
        withContext(Dispatchers.IO) {
            synchronized(writer) {
                writer.write(json)
                writer.newLine()
                writer.flush()
            }
        }
    }

    private class ClientSession(val socket: Socket) {
        @Volatile
        var writer: BufferedWriter? = null

        @Volatile
        var subscribed: Boolean = false

        fun close() {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }
}
