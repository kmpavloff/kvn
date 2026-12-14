package ru.fourqube.kvn.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * The system VPN (docs/M2.md, section 7): takes a TUN from Android and
 * hands it to the core's engine (vpn.start, mode "tun"). The core is the
 * process-wide one of [CoreHolder]; the UI sees the state through the
 * core's vpn.state / vpn.stats events and the service's notices
 * ([VpnNotices]).
 *
 * Decisions (docs/M2.md 7.1):
 * - All IPv4 goes into the TUN; IPv6 gets no address or route, so Android
 *   blocks it on the VPN network (no leak, and no AAAA lookups that a node
 *   without IPv6 could not serve).
 * - DNS: the TUN's resolver is a public address routed into the tunnel;
 *   the engine answers every port-53 query itself, over DoH through the
 *   tunnel; Android's opportunistic DNS over TLS to that address also goes
 *   through the tunnel.
 * - The app itself is excluded from the VPN (addDisallowedApplication):
 *   the engine's connections to the node, its lookups of a node's host
 *   name and the temporary tunnels of profile refreshes use the
 *   underlying network, so there is no routing loop and no need for a
 *   socket protector. The app makes no user traffic of its own.
 * - Kill switch: while the service runs, everything stays in the TUN even
 *   if the node is unreachable (connections fail, nothing leaks). When
 *   access is lost (paused, revoked, quota, expiry) or Android revokes the
 *   VPN, the service stops and says why in a notification and in the app;
 *   traffic then goes direct unless "Block connections without VPN" is on.
 * - Networks (Wi‑Fi ↔ mobile): nothing to do. setUnderlyingNetworks is not
 *   called, so Android reports the current default network as the VPN's
 *   underlying one; the engine's sockets (outside the VPN) are destroyed
 *   with the old network, apps' connections through them end at once, and
 *   new ones go over the new network.
 *
 * Threads: all VPN work runs on one worker thread, in order; callbacks to
 * callers come on the main thread. Logs name lifecycle steps and error
 * codes only: no destinations, addresses or profile data.
 */
class KvnVpnService : VpnService() {
    private val worker = Executors.newSingleThreadScheduledExecutor()

    // Worker thread only.
    private var tun: ParcelFileDescriptor? = null
    private var running = false
    private var clusterName = ""
    private var refreshTask: ScheduledFuture<*>? = null

    // The latest start ID (main thread writes). A stop passes the ID that
    // was current when it was asked for to stopSelf, so a connect that came
    // after it keeps the service.
    @Volatile
    private var lastStartId = 0

    private val observer: (String, JSONObject) -> Unit = { type, data ->
        if (type == "profile.changed") {
            val state = data.optJSONObject("state")
            val id = lastStartId
            if (state != null) worker.execute { onProfile(state, id) }
        }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        createChannel(this)
        CoreHolder.addObserver(observer)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        if (intent?.action == ACTION_DISCONNECT) {
            Log.i(TAG, "stop: notification")
            worker.execute { stop(null, startId) }
            return START_NOT_STICKY
        }
        // ACTION_CONNECT from the app; SERVICE_INTERFACE from the system
        // (Always-on VPN); null intent: restarted after the process died.
        val fromUi = intent?.action == ACTION_CONNECT
        Log.i(TAG, "start: " + if (fromUi) "app" else if (intent == null) "restart" else "system")
        goForeground(statusNotification(getString(R.string.vpn_connecting), ""))
        worker.execute { connect(fromUi, startId) }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN app took over, or the user revoked the permission.
        Log.i(TAG, "revoked by the system")
        val id = lastStartId
        worker.execute { stop(Notice(CODE_REVOKED, getString(R.string.vpn_stopped_revoked)), id) }
    }

    override fun onDestroy() {
        CoreHolder.removeObserver(observer)
        instance = null
        worker.execute { if (running) stop(null, 0, stopService = false) }
        worker.shutdown()
        super.onDestroy()
    }

    // --- worker thread ---

    private fun connect(fromUi: Boolean, startId: Int) {
        if (running) {
            reply(CoreHolder.call("vpn.state", "{}"))
            return
        }
        CoreHolder.ensureOpen(this)?.let { return fail(it, fromUi, startId) }
        if (prepare(this) != null) {
            return fail(error(CODE_PERMISSION, "the VPN permission is not granted"), fromUi, startId)
        }
        // Access: the stored state, re-checked with the node if it says no
        // (it may be stale, e.g. an Always-on start after a resume).
        var out = CoreHolder.call("profile.state", "{}")
        var profile = JSONObject(out).optJSONObject("result") ?: return fail(out, fromUi, startId)
        if (stateOf(profile) != "active") {
            out = recheckAccess()
            profile = JSONObject(out).optJSONObject("result") ?: return fail(out, fromUi, startId)
            if (stateOf(profile) != "active") return fail(accessDenied(profile), fromUi, startId)
        }
        clusterName = profile.optString("cluster_name")

        val pfd = try {
            Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(MTU)
                .addAddress(TUN_ADDRESS, TUN_PREFIX)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(TUN_DNS)
                .addDisallowedApplication(packageName)
                .setConfigureIntent(openApp())
                .apply { if (Build.VERSION.SDK_INT >= 29) setMetered(false) }
                .establish()
        } catch (e: Exception) {
            Log.w(TAG, "establish: ${e.javaClass.simpleName}")
            null
        } ?: return fail(error(CODE_ESTABLISH, "Android did not create the VPN interface"), fromUi, startId)

        val req = JSONObject().put("mode", "tun").put("tun_fd", pfd.fd).put("mtu", MTU)
        out = CoreHolder.call("vpn.start", req.toString())
        if (JSONObject(out).has("error")) {
            closeQuietly(pfd)
            return fail(out, fromUi, startId)
        }
        tun = pfd
        running = true
        Log.i(TAG, "running")
        notifyStatus(getString(R.string.vpn_connected), getString(R.string.vpn_connected_text, clusterName))
        getSystemService(NotificationManager::class.java).cancel(NOTE_STOPPED) // an old "why it stopped"
        // Check access at once through the tunnel (the stored state may be
        // stale), then every few minutes: a paused device's tunnel carries
        // nothing, and the node tells why (profile.changed → onProfile).
        refreshTask = worker.scheduleWithFixedDelay(::refresh, 0, REFRESH_MINUTES, TimeUnit.MINUTES)
        reply(out)
    }

    /**
     * profile.refresh for a start whose stored state says "no access".
     * Always-on starts the service at boot before any network is up
     * (seen on the emulator: 2 s before the first network), so a failure
     * to reach the node is retried a few times, then reported.
     */
    private fun recheckAccess(): String {
        var out = ""
        for ((i, wait) in listOf(0L, 5L, 10L, 20L).withIndex()) {
            if (wait > 0) Thread.sleep(wait * 1000)
            out = CoreHolder.call("profile.refresh", "{}")
            val code = JSONObject(out).optJSONObject("error")?.optString("code") ?: return out
            if (code != "failed" && code != "timeout") return out
            Log.i(TAG, "access check failed: $code (attempt ${i + 1})")
        }
        return out
    }

    private fun refresh() {
        if (!running) return
        val out = JSONObject(CoreHolder.call("profile.refresh", "{}"))
        // A failure here is a connection problem (the core asks the node
        // through the enrollment user before giving up): keep the tunnel.
        out.optJSONObject("error")?.let { Log.i(TAG, "access check failed: ${it.optString("code")}") }
    }

    private fun onProfile(state: JSONObject, startId: Int) {
        if (!running || stateOf(state) == "active") return
        Log.i(TAG, "access lost: ${stateOf(state)}")
        val reason = state.optJSONObject("status")?.optString("reason") ?: ""
        stop(Notice(CODE_ACCESS_LOST, getString(R.string.vpn_stopped_access), stateOf(state), reason), startId)
    }

    /** Stops the tunnel; [notice] says why when the user did not ask. */
    private fun stop(notice: Notice?, startId: Int, done: ((String) -> Unit)? = null, stopService: Boolean = true) {
        refreshTask?.cancel(false)
        refreshTask = null
        val out = CoreHolder.call("vpn.stop", "{}")
        tun?.let { closeQuietly(it) }
        tun = null
        running = false
        Log.i(TAG, "stopped" + (notice?.let { ": ${it.code}" } ?: ""))
        if (notice != null) {
            VpnNotices.post(notice)
            showStopped(notice.text)
        }
        if (stopService) main.post { stopSelf(startId) }
        done?.let { main.post { it(out) } }
    }

    private fun fail(envelope: String, fromUi: Boolean, startId: Int) {
        val e = JSONObject(envelope).optJSONObject("error") ?: JSONObject()
        val code = e.optString("code", "failed")
        Log.i(TAG, "start failed: $code")
        reply(envelope)
        if (!fromUi) {
            // Nobody is looking at the app: say it in a notification.
            val p = e.optJSONObject("profile")
            val notice = Notice(code, startFailedText(code), p?.let { stateOf(it) } ?: "",
                p?.optJSONObject("status")?.optString("reason") ?: "")
            VpnNotices.post(notice)
            showStopped(notice.text)
        }
        main.post { stopSelf(startId) }
    }

    private fun startFailedText(code: String) = getString(
        when (code) {
            "not_enrolled" -> R.string.vpn_stopped_not_enrolled
            CODE_ACCESS_DENIED -> R.string.vpn_stopped_access
            CODE_PERMISSION -> R.string.vpn_stopped_permission
            else -> R.string.vpn_stopped_failed
        },
    )

    private fun reply(envelope: String) {
        main.post {
            val ws = waiting.toList()
            waiting.clear()
            for (w in ws) w(envelope)
        }
    }

    // --- notifications ---

    private fun goForeground(n: Notification) {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTE_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTE_STATUS, n)
            }
        } catch (e: Exception) {
            // E.g. a restart in the background without an exemption. An
            // established VPN is bound by the system and keeps the process
            // alive anyway; only the notification is missing.
            Log.w(TAG, "foreground: ${e.javaClass.simpleName}")
        }
    }

    private fun notifyStatus(title: String, text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTE_STATUS, statusNotification(title, text))
    }

    private fun statusNotification(title: String, text: String): Notification {
        val stop = PendingIntent.getService(
            this, 0, Intent(this, KvnVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return builder()
            .setContentTitle(title)
            .apply { if (text.isNotEmpty()) setContentText(text) }
            .setOngoing(true)
            .setContentIntent(openApp())
            .addAction(Notification.Action.Builder(null, getString(R.string.vpn_disconnect), stop).build())
            .build()
    }

    private fun showStopped(text: String) {
        val n = builder()
            .setContentTitle(getString(R.string.vpn_stopped))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setContentIntent(openApp())
            .build()
        getSystemService(NotificationManager::class.java).notify(NOTE_STOPPED, n)
    }

    private fun builder(): Notification.Builder {
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else @Suppress("DEPRECATION") Notification.Builder(this)
        return b.setSmallIcon(R.drawable.ic_vpn).setShowWhen(false).setCategory(Notification.CATEGORY_SERVICE)
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** Why the service stopped by itself (for the UI and the notification). */
    data class Notice(val code: String, val text: String, val state: String = "", val reason: String = "") {
        fun toMap(): Map<String, Any?> = mapOf("code" to code, "state" to state, "reason" to reason)
    }

    companion object {
        const val ACTION_CONNECT = "ru.fourqube.kvn.app.vpn.CONNECT"
        const val ACTION_DISCONNECT = "ru.fourqube.kvn.app.vpn.DISCONNECT"

        // Codes of the bridge (the UI localizes them).
        const val CODE_PERMISSION = "vpn_permission_denied"
        const val CODE_ESTABLISH = "vpn_establish_failed"
        const val CODE_ACCESS_DENIED = "access_denied"
        const val CODE_ACCESS_LOST = "access_lost"
        const val CODE_REVOKED = "vpn_revoked"

        private const val TAG = "kvn.vpn"

        /** The TUN's MTU; the engine gets the same (vpn.start "mtu"). */
        const val MTU = 1500
        private const val TUN_ADDRESS = "172.19.0.1"
        private const val TUN_PREFIX = 30

        // Any address routed into the TUN would do: the engine answers port
        // 53 itself. A public one, so that Android's opportunistic DNS over
        // TLS (port 853) also goes through the tunnel instead of to a
        // private address that the engine sends direct.
        private const val TUN_DNS = "1.1.1.1"
        private const val REFRESH_MINUTES = 5L
        private const val CHANNEL = "vpn"
        private const val NOTE_STATUS = 1
        private const val NOTE_STOPPED = 2

        private val main = Handler(Looper.getMainLooper())

        @Volatile
        private var instance: KvnVpnService? = null

        // Callers waiting for the outcome of a connect (main thread).
        private val waiting = mutableListOf<(String) -> Unit>()

        /**
         * Starts the VPN (the permission is granted); [done] gets the
         * outcome on the main thread: the vpn.start envelope or an error
         * envelope. Main thread.
         */
        fun connect(context: Context, done: (String) -> Unit) {
            waiting.add(done)
            val i = Intent(context, KvnVpnService::class.java).setAction(ACTION_CONNECT)
            try {
                if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
            } catch (e: Exception) {
                waiting.remove(done)
                done(error("vpn_unavailable", "cannot start the VPN service: ${e.javaClass.simpleName}"))
            }
        }

        /** Stops the VPN; [done] gets the vpn.stop envelope (main thread). */
        fun disconnect(done: (String) -> Unit) {
            val s = instance
            if (s == null) {
                // No service (e.g. the proxy of a debug session): stop the engine.
                Executors.newSingleThreadExecutor().also { ex ->
                    ex.execute {
                        val out = CoreHolder.call("vpn.stop", "{}")
                        main.post { done(out) }
                        ex.shutdown()
                    }
                }
                return
            }
            Log.i(TAG, "stop: app")
            val id = s.lastStartId
            s.worker.execute { s.stop(null, id, done) }
        }

        fun createChannel(context: Context) {
            if (Build.VERSION.SDK_INT < 26) return
            val ch = NotificationChannel(CHANNEL, context.getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
            ch.setShowBadge(false)
            context.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }

        private fun stateOf(profile: JSONObject) = profile.optJSONObject("status")?.optString("state") ?: ""

        private fun accessDenied(profile: JSONObject): String = JSONObject().put(
            "error",
            JSONObject().put("code", CODE_ACCESS_DENIED)
                .put("message", "access is ${stateOf(profile)}")
                .put("profile", profile),
        ).toString()

        private fun error(code: String, message: String) = CoreHolder.error(code, message)

        private fun closeQuietly(p: ParcelFileDescriptor) {
            try {
                p.close()
            } catch (e: Exception) {
                // nothing to do
            }
        }
    }
}

/**
 * Notices of the VPN service for the UI (the "kvn/vpn" channel): why the
 * VPN stopped by itself. Main thread.
 */
internal object VpnNotices {
    private val main = Handler(Looper.getMainLooper())
    var listener: ((Map<String, Any?>) -> Unit)? = null

    fun post(n: KvnVpnService.Notice) {
        main.post { listener?.invoke(n.toMap()) }
    }
}
