package ru.fourqube.kvn.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kvncore.Core
import kvncore.EventListener
import kvncore.Kvncore
import org.json.JSONObject
import java.io.File
import java.util.ArrayDeque
import java.util.concurrent.Executors

/**
 * The core for the whole process (docs/M2.md, section 2): one per process,
 * shared by every Flutter engine and the VpnService ([KvnVpnService]).
 */
internal object CoreHolder {
    private val main = Handler(Looper.getMainLooper())
    private var core: Core? = null

    // Events go to the attached sink on the main thread; while no Dart
    // side listens they wait in a bounded queue. Traffic counters are not
    // queued: each is a snapshot, and with an Always-on VPN and no UI they
    // would fill the queue every second.
    private var sink: EventChannel.EventSink? = null
    private val pending = ArrayDeque<String>()
    private const val MAX_PENDING = 2000

    // Native observers of the core's events (the VpnService), main thread.
    private val observers = mutableListOf<(type: String, data: JSONObject) -> Unit>()

    private val listener = EventListener { json ->
        main.post {
            val s = sink
            if (s != null) {
                s.success(json)
            } else if (!json.contains("\"type\":\"vpn.stats\"")) {
                if (pending.size == MAX_PENDING) pending.removeFirst()
                pending.addLast(json)
            }
            if (observers.isNotEmpty()) {
                val e = try {
                    JSONObject(json)
                } catch (e: Exception) {
                    null
                }
                val type = e?.optString("type") ?: ""
                if (type != "vpn.stats") {
                    val data = e?.optJSONObject("data") ?: JSONObject()
                    for (o in observers.toList()) o(type, data)
                }
            }
        }
    }

    /** Main thread. */
    fun addObserver(o: (String, JSONObject) -> Unit) {
        observers.add(o)
    }

    /** Main thread. */
    fun removeObserver(o: (String, JSONObject) -> Unit) {
        observers.remove(o)
    }

    fun attach(s: EventChannel.EventSink) {
        sink = s
        while (pending.isNotEmpty()) s.success(pending.removeFirst())
    }

    fun detach() {
        sink = null
    }

    private var baseDir: File? = null

    /**
     * Opens the core once; returns a response envelope (JSON). [dataDir]
     * (debuggable builds only, for integration tests) puts the core's data
     * into a separate directory so a test starts from a clean state without
     * touching the app's real data.
     */
    fun open(context: Context, dataDir: String?): String = openCore(context, dataDir) ?: ok(info(context))

    /** Opens the core once; returns null when it is open, else the error envelope. */
    @Synchronized
    private fun openCore(context: Context, dataDir: String?): String? {
        if (core != null) return null
        val debuggable = (context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val dir = if (dataDir != null && debuggable && Regex("[A-Za-z0-9._-]{1,64}").matches(dataDir)) {
            File(context.filesDir, "kvn-$dataDir")
        } else {
            File(context.filesDir, "kvn")
        }
        val key = try {
            StorageKey.load(context)
        } catch (e: Exception) {
            return error("storage_key_unavailable", e.message ?: "the storage key is unavailable")
        }
        val config = JSONObject()
            .put("base_dir", dir.absolutePath)
            .put("agent_dir", NodeAssets.agentDir(context).absolutePath)
            .put("xray_dir", NodeAssets.xrayDir(context).absolutePath)
            .put("xray_download", true)
        return try {
            core = Kvncore.open(config.toString(), key, listener)
            baseDir = dir
            null
        } catch (e: Exception) {
            // The error text is the core's error JSON.
            val msg = e.message ?: ""
            if (msg.startsWith("{")) "{\"error\":$msg}" else error("failed", msg)
        } finally {
            key.fill(0)
        }
    }

    /**
     * Opens the core with the app's own data directory unless it is open
     * already (the VpnService started by the system without the UI:
     * Always-on VPN, restart after the process died). Returns null when
     * the core is open, else the error envelope.
     */
    fun ensureOpen(context: Context): String? = openCore(context, null)

    fun call(method: String, request: String): String {
        val c = synchronized(this) { core } ?: return error("closed", "the core is not open")
        return c.call(method, request)
    }

    fun prepareAdminAssets(context: Context): String = try {
        val files = NodeAssets.unpack(context)
        ok(JSONObject().put("agents", files["agents"]?.size ?: 0).put("xray", files["xray"]?.size ?: 0))
    } catch (e: Exception) {
        error("storage", "cannot unpack the server files: ${e.message}")
    }

    private fun info(context: Context) = JSONObject()
        .put("platform", "android")
        .put("base_dir", baseDir?.absolutePath ?: "")
        .put("xray_bundled", NodeAssets.bundled(context, "xray").isNotEmpty())
        .put("agents_bundled", NodeAssets.bundled(context, "agents").isNotEmpty())

    private fun ok(result: JSONObject) = JSONObject().put("result", result).toString()

    fun error(code: String, message: String) =
        JSONObject().put("error", JSONObject().put("code", code).put("message", message)).toString()
}

/**
 * Channels of the core: "kvn/core" (open, call, prepareAdminAssets; all
 * run off the main thread, results come back on it) and
 * "kvn/core/events" (the core's events, on the main thread).
 */
internal class CoreBridge(private val context: Context, messenger: BinaryMessenger) {
    private val main = Handler(Looper.getMainLooper())
    private val methods = MethodChannel(messenger, "kvn/core")
    private val events = EventChannel(messenger, "kvn/core/events")

    init {
        methods.setMethodCallHandler(::onCall)
        events.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, sink: EventChannel.EventSink) = CoreHolder.attach(sink)
            override fun onCancel(arguments: Any?) = CoreHolder.detach()
        })
    }

    private fun onCall(call: MethodCall, result: MethodChannel.Result) {
        val work: () -> String = when (call.method) {
            "open" -> {
                val dataDir = call.argument<String>("dataDir")
                ({ CoreHolder.open(context, dataDir) })
            }
            "call" -> {
                val method = call.argument<String>("method") ?: ""
                val request = call.argument<String>("request") ?: "{}"
                ({ CoreHolder.call(method, request) })
            }
            "prepareAdminAssets" -> { -> CoreHolder.prepareAdminAssets(context) }
            else -> {
                result.notImplemented()
                return
            }
        }
        pool.execute {
            val out = try {
                work()
            } catch (e: Throwable) {
                CoreHolder.error("internal", "bridge: ${e.javaClass.simpleName}")
            }
            main.post { result.success(out) }
        }
    }

    fun dispose() {
        methods.setMethodCallHandler(null)
        events.setStreamHandler(null)
    }

    companion object {
        // Calls block for as long as the method runs (up to ~30 s for
        // network calls) and may run concurrently.
        private val pool = Executors.newCachedThreadPool()
    }
}
