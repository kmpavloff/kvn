package ru.fourqube.kvn.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.Executors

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
 * - DNS (docs/M5.md, 8.2): the TUN's resolver is 172.19.0.2, inside the
 *   TUN's own /30 (as on macOS); the engine answers every port-53 query
 *   itself, each name by the resolver of the way its traffic goes (through
 *   the tunnel, or the underlying network's for names that go direct with
 *   split tunnelling). vpn.start gets the address as "tun_dns": the engine
 *   refuses TCP 853 to it, so Android's opportunistic DNS over TLS
 *   (Private DNS "Automatic") fails at once and falls back to plain DNS,
 *   which the engine answers. No socket protector is set (docs/M5.md,
 *   17.2): with one, the engine's system resolver stops working.
 * - The app itself is excluded from the VPN (addDisallowedApplication):
 *   the engine's connections to the node, its lookups of a node's host
 *   name and the temporary tunnels of profile refreshes use the
 *   underlying network, so there is no routing loop and no need for a
 *   socket protector. The app makes no user traffic of its own.
 * - Per app (docs/M5.md, 10.1): the core keeps the device's choice
 *   (routing.apps_get); every TUN build applies it — "all but the
 *   selected": addDisallowedApplication for them and the app itself;
 *   "only the selected": addAllowedApplication for them (the app is not
 *   among them, so it stays outside its VPN as before). Packages that are
 *   not installed (or not visible to the app) are skipped; if none of the
 *   "only" ones is, every app goes through the VPN (the safe way; the
 *   apps screen says so), as with a settings file that cannot be read.
 *   Android changes the lists only with a new interface: on
 *   routing.apps_changed the service establishes one with the new lists
 *   (the old one is deactivated at that moment, so traffic goes by either
 *   the old lists or the new ones, never elsewhere), hands it to the core
 *   (vpn.update tun_fd: the engine restarts on it with the same server,
 *   without vpn.state, so the UI stays "on"), then closes the old one.
 *   Open connections break; the apps screen warns before applying.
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
 * - Link and access while running: the core watches whether the node
 *   answers through the tunnel (vpn.link, docs/CORE-API.md "Связь с
 *   узлом") and asks the node when in doubt; the notification says when
 *   the node does not answer, and a profile.changed without access stops
 *   the VPN with the reason.
 * - Servers (docs/M3.md, 6.6): the core chooses the server and moves to
 *   another one by restarting its engine on the same TUN descriptor; the
 *   service, routes, the app's exclusion and the watcher are not
 *   involved. "down" (and with it "no link" here) comes only when no other
 *   server answered. After process death and for Always-on the core
 *   starts with the user's pinned server or the last working one.
 * - Process death: the user's choice ("the tunnel should be up") is kept
 *   in preferences. Android does not bring the service back by itself
 *   after the process died with an established VPN (see [VpnWatch]), so a
 *   small watcher process restarts it (ACTION_RESTORE); a restart with a
 *   null intent (START_STICKY) is handled the same way. The tunnel comes
 *   back only if it was up and the user did not turn it off.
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
    private var linkDown = false

    // Split tunnelling sends some traffic direct (routing.get "direct"):
    // the notification says so instead of "all traffic goes through".
    private var split = false

    // The per-app lists of the current TUN.
    private var apps = AppsPlan.ALL

    // The latest start ID (main thread writes). A stop passes the ID that
    // was current when it was asked for to stopSelf, so a connect that came
    // after it keeps the service.
    @Volatile
    private var lastStartId = 0

    private val observer: (String, JSONObject) -> Unit = { type, data ->
        when (type) {
            "profile.changed" -> {
                val state = data.optJSONObject("state")
                val id = lastStartId
                if (state != null) worker.execute { onProfile(state, id) }
            }
            "vpn.link" -> {
                val state = data.optString("state")
                worker.execute { onLink(state) }
            }
            // The core moved the engine to another server (same TUN, the
            // service is not involved); logged without names or addresses.
            "vpn.server" -> Log.i(TAG, "server: " + data.optString("reason"))
            // Split tunnelling settings changed; the core restarts the
            // engine in the same TUN itself, the notification follows.
            "routing.changed" -> worker.execute { onRouting() }
            // The per-app choice changed: a new TUN with the new lists.
            "routing.apps_changed" -> {
                val id = lastStartId
                worker.execute { onApps(id) }
            }
        }
    }

    // The watcher process (VpnWatch) restarts the service if this process
    // dies while the tunnel is up. Main thread.
    private var watch: Messenger? = null
    private var watchBound = false
    private val token = Messenger(Handler(Looper.getMainLooper()))
    private val watchConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val m = Messenger(binder ?: return)
            watch = m
            send(m, VpnWatch.MSG_ARM)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            // The watcher died; Android restarts it for the binding and
            // onServiceConnected arms it again.
            watch = null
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
            wantOn(this, false)
            worker.execute { stop(null, startId) }
            return START_NOT_STICKY
        }
        // ACTION_CONNECT from the app; SERVICE_INTERFACE from the system
        // (Always-on VPN); ACTION_RESTORE from the watcher and a null
        // intent (START_STICKY) after the process died.
        val fromUi = intent?.action == ACTION_CONNECT
        val restore = intent == null || intent.action == ACTION_RESTORE
        Log.i(TAG, "start: " + if (fromUi) "app" else if (intent == null) "restart" else if (restore) "restore" else "system")
        // A start with startForegroundService must reach startForeground
        // even if it ends at once.
        goForeground(statusNotification(text(R.string.vpn_connecting), ""))
        if (restore && !wantsOn(this)) {
            Log.i(TAG, "restore: the VPN was off")
            worker.execute { if (!running) main.post { stopSelf(startId) } }
            return START_NOT_STICKY
        }
        worker.execute { connect(fromUi, startId) }
        return START_STICKY
    }

    // Android 13+: the app's language changed in the system settings.
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        createChannel(this)
        worker.execute { refreshTexts() }
    }

    override fun onRevoke() {
        // Another VPN app took over, or the user revoked the permission.
        Log.i(TAG, "revoked by the system")
        wantOn(this, false)
        val id = lastStartId
        worker.execute { stop(Notice(CODE_REVOKED, text(R.string.vpn_stopped_revoked)), id) }
    }

    override fun onDestroy() {
        CoreHolder.removeObserver(observer)
        disarmWatch()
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

        val (pfd, plan) = establish(planApps())
            ?: return fail(error(CODE_ESTABLISH, "Android did not create the VPN interface"), fromUi, startId)

        val req = JSONObject().put("mode", "tun").put("tun_fd", pfd.fd).put("mtu", MTU).put("tun_dns", TUN_DNS)
        out = CoreHolder.call("vpn.start", req.toString())
        if (JSONObject(out).has("error")) {
            closeQuietly(pfd)
            return fail(out, fromUi, startId)
        }
        tun = pfd
        running = true
        linkDown = false
        apps = plan
        split = splitRouting()
        rememberLockdown()
        Log.i(TAG, "running" + (if (split) ", split" else "") + ", apps: " + plan.describe())
        wantOn(this, true)
        main.post { armWatch() }
        notifyStatus(text(R.string.vpn_connected), connectedText())
        getSystemService(NotificationManager::class.java).cancel(NOTE_STOPPED) // an old "why it stopped"
        // Access is checked by the core's link monitor: at once through
        // the tunnel (the stored state may be stale), when connections
        // fail, and every few minutes; a paused device's tunnel carries
        // nothing, and the node tells why (profile.changed → onProfile).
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

    private fun onProfile(state: JSONObject, startId: Int) {
        if (!running || stateOf(state) == "active") return
        Log.i(TAG, "access lost: ${stateOf(state)}")
        wantOn(this, false)
        val reason = state.optJSONObject("status")?.optString("reason") ?: ""
        stop(Notice(CODE_ACCESS_LOST, text(R.string.vpn_stopped_access), stateOf(state), reason), startId)
    }

    /**
     * vpn.link: the node stopped answering through the tunnel (traffic
     * stays in the tunnel: nothing leaks), or answers again.
     */
    private fun onLink(state: String) {
        if (!running) return
        val down = state == "down"
        if (down == linkDown) return
        linkDown = down
        Log.i(TAG, "link: $state")
        refreshTexts()
    }

    /**
     * The per-app choice (routing.apps_get) resolved against the installed
     * packages. Everything through the VPN if the core cannot tell (an
     * unreadable file, an older core).
     */
    private fun planApps(): AppsPlan {
        val r = try {
            JSONObject(CoreHolder.call("routing.apps_get", "{}")).optJSONObject("result")
        } catch (e: Exception) {
            null
        } ?: return AppsPlan.ALL
        val mode = r.optString("mode")
        if (mode != APPS_EXCLUDE && mode != APPS_ONLY) return AppsPlan.ALL
        val list = r.optJSONArray("packages")
        val installed = (0 until (list?.length() ?: 0)).map { list!!.optString(it) }
            .filter { it.isNotEmpty() && it != packageName && installed(it) }
            .sorted()
        return when {
            mode == APPS_ONLY && installed.isEmpty() -> AppsPlan(APPS_ALL, emptyList(), fallback = true)
            installed.isEmpty() -> AppsPlan.ALL
            else -> AppsPlan(mode, installed)
        }
    }

    private fun installed(pkg: String): Boolean = try {
        @Suppress("DEPRECATION")
        packageManager.getApplicationInfo(pkg, 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    /**
     * A new TUN with [want]'s lists; returns it with the lists it really
     * has (a package uninstalled meanwhile is skipped; "only" with none
     * left becomes everything through the VPN), or null.
     */
    private fun establish(want: AppsPlan): Pair<ParcelFileDescriptor, AppsPlan>? {
        return try {
            val b = Builder()
                .setSession(text(R.string.app_name))
                .setMtu(MTU)
                .addAddress(TUN_ADDRESS, TUN_PREFIX)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(TUN_DNS)
                .setConfigureIntent(openApp())
                .apply { if (Build.VERSION.SDK_INT >= 29) setMetered(false) }
            val added = mutableListOf<String>()
            for (p in want.packages) {
                try {
                    if (want.mode == APPS_ONLY) b.addAllowedApplication(p) else b.addDisallowedApplication(p)
                    added.add(p)
                } catch (e: PackageManager.NameNotFoundException) {
                    // uninstalled since planApps
                }
            }
            val got = if (added.isEmpty()) AppsPlan(APPS_ALL, emptyList(), fallback = want.mode == APPS_ONLY) else AppsPlan(want.mode, added)
            // The app itself never goes through its own VPN. With no
            // allowed app the builder has no allowed list yet, so this is
            // still possible (and needed: else the VPN would take every
            // app, the engine included).
            if (got.mode != APPS_ONLY) b.addDisallowedApplication(packageName)
            val pfd = b.establish() ?: return null
            pfd to got
        } catch (e: Exception) {
            Log.w(TAG, "establish: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * routing.apps_changed: if the lists differ from the current TUN's, a
     * new TUN with them, the engine moved onto it, the old one closed.
     */
    private fun onApps(startId: Int) {
        if (!running) return
        val want = planApps()
        if (want == apps) return
        val old = tun ?: return
        val (pfd, plan) = establish(want) ?: run {
            // Android refused a new interface (e.g. the permission was
            // just withdrawn: onRevoke follows); the old one stays.
            Log.w(TAG, "apps: no new interface, the old lists stay")
            return
        }
        val out = CoreHolder.call("vpn.update", JSONObject().put("tun_fd", pfd.fd).toString())
        val state = JSONObject(out).optJSONObject("result")?.optString("state")
        if (state != "running") {
            // The engine did not start on the new interface: the VPN is
            // down; say so rather than keep a TUN nobody reads.
            Log.w(TAG, "apps: the engine did not move: " + (JSONObject(out).optJSONObject("error")?.optString("code") ?: state))
            tun = pfd
            wantOn(this, false)
            stop(Notice(CODE_FAILED, text(R.string.vpn_stopped_error)), startId)
            closeQuietly(old)
            return
        }
        tun = pfd
        closeQuietly(old)
        apps = plan
        Log.i(TAG, "apps: " + plan.describe())
        rememberLockdown()
        refreshTexts()
    }

    /**
     * Whether Android blocks connections without VPN (lockdown, Android
     * 10+), as the running service sees it; kept for the apps screen while
     * the VPN is off (it is only known from inside the running service).
     */
    private fun rememberLockdown() {
        if (Build.VERSION.SDK_INT < 29) return
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(LOCKDOWN, isLockdownEnabled).apply()
    }

    /** routing.changed: whether some traffic goes direct now. */
    private fun onRouting() {
        if (!running) return
        val now = splitRouting()
        if (now == split) return
        split = now
        Log.i(TAG, "routing: " + if (split) "split" else "all through the tunnel")
        refreshTexts()
    }

    /**
     * The active connection's split tunnelling sends some traffic direct
     * (routing.get "direct"; the VPN runs the active connection). False if
     * the core cannot tell (an unreadable settings file: the engine then
     * runs without split tunnelling).
     */
    private fun splitRouting(): Boolean = try {
        JSONObject(CoreHolder.call("routing.get", "{}")).optJSONObject("result")?.optBoolean("direct") == true
    } catch (e: Exception) {
        false
    }

    private fun connectedText(): String =
        if (split || apps.bypass) text(R.string.vpn_connected_split_text) else text(R.string.vpn_connected_text, clusterName)

    /** The status notification says the current state (also anew after a language change). */
    private fun refreshTexts() {
        if (!running) return
        if (linkDown) {
            notifyStatus(text(R.string.vpn_no_link), text(R.string.vpn_no_link_text))
        } else {
            notifyStatus(text(R.string.vpn_connected), connectedText())
        }
    }

    /** Stops the tunnel; [notice] says why when the user did not ask. */
    private fun stop(notice: Notice?, startId: Int, done: ((String) -> Unit)? = null, stopService: Boolean = true) {
        main.post { disarmWatch() }
        val out = CoreHolder.call("vpn.stop", "{}")
        tun?.let { closeQuietly(it) }
        tun = null
        running = false
        split = false
        apps = AppsPlan.ALL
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
        // Nothing a restore could fix without the user: do not try again.
        if (code == CODE_ACCESS_DENIED || code == CODE_PERMISSION || code == "not_enrolled" || code == CODE_STORAGE_CORRUPT) {
            wantOn(this, false)
        }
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

    // --- the watcher (main thread) ---

    private fun armWatch() {
        if (watchBound || instance !== this) return
        watchBound = try {
            bindService(Intent(this, VpnWatch::class.java), watchConnection, Context.BIND_AUTO_CREATE)
        } catch (e: Exception) {
            Log.w(TAG, "watch: ${e.javaClass.simpleName}")
            false
        }
    }

    private fun disarmWatch() {
        watch?.let { send(it, VpnWatch.MSG_DISARM) }
        watch = null
        if (watchBound) {
            watchBound = false
            try {
                unbindService(watchConnection)
            } catch (e: Exception) {
                // not bound
            }
        }
    }

    private fun send(m: Messenger, what: Int) {
        try {
            m.send(Message.obtain(null, what).also { it.replyTo = token })
        } catch (e: Exception) {
            Log.w(TAG, "watch: ${e.javaClass.simpleName}")
        }
    }

    private fun startFailedText(code: String) = text(
        when (code) {
            "not_enrolled" -> R.string.vpn_stopped_not_enrolled
            CODE_STORAGE_CORRUPT -> R.string.vpn_stopped_damaged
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

    /** A text in the app's language (AppLocale), not just the system's. */
    private fun text(id: Int, vararg args: Any): String = AppLocale.localized(this).getString(id, *args)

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
            .addAction(Notification.Action.Builder(null, text(R.string.vpn_disconnect), stop).build())
            .build()
    }

    private fun showStopped(text: String) {
        val n = builder()
            .setContentTitle(text(R.string.vpn_stopped))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setContentIntent(openApp())
            .build()
        getSystemService(NotificationManager::class.java).notify(NOTE_STOPPED, n)
    }

    private fun builder(): Notification.Builder {
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else @Suppress("DEPRECATION") Notification.Builder(this)
        return b.setSmallIcon(R.drawable.ic_stat_kvn).setShowWhen(false).setCategory(Notification.CATEGORY_SERVICE)
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /**
     * The per-app lists of a TUN: [mode] "all", "exclude" or "only" with
     * the installed [packages] (sorted; the app itself is not among them);
     * [fallback]: "only" was asked but none of its apps is installed.
     */
    data class AppsPlan(val mode: String, val packages: List<String>, val fallback: Boolean = false) {
        /** Some apps go around the VPN (the notification says so). */
        val bypass get() = mode != APPS_ALL

        /** For the log: the mode and a count, never the packages. */
        fun describe() = mode + (if (packages.isNotEmpty()) " ${packages.size}" else "") + (if (fallback) " (none of the selected is installed)" else "")

        companion object {
            val ALL = AppsPlan(APPS_ALL, emptyList())
        }
    }

    /** Why the service stopped by itself (for the UI and the notification). */
    data class Notice(val code: String, val text: String, val state: String = "", val reason: String = "") {
        fun toMap(): Map<String, Any?> = mapOf("code" to code, "state" to state, "reason" to reason)
    }

    companion object {
        const val ACTION_CONNECT = "ru.fourqube.kvn.app.vpn.CONNECT"
        const val ACTION_DISCONNECT = "ru.fourqube.kvn.app.vpn.DISCONNECT"

        // From the watcher (VpnWatch): the process died with the tunnel up.
        const val ACTION_RESTORE = "ru.fourqube.kvn.app.vpn.RESTORE"

        // Codes of the bridge (the UI localizes them).
        const val CODE_PERMISSION = "vpn_permission_denied"
        const val CODE_ESTABLISH = "vpn_establish_failed"
        const val CODE_ACCESS_DENIED = "access_denied"
        const val CODE_ACCESS_LOST = "access_lost"
        const val CODE_REVOKED = "vpn_revoked"

        // The engine stopped and could not go on (the UI says "the VPN
        // stopped because of an error").
        const val CODE_FAILED = "vpn_failed"

        // Per-app modes (routing.apps_get).
        private const val APPS_ALL = "all"
        private const val APPS_EXCLUDE = "exclude"
        private const val APPS_ONLY = "only"

        /** The core cannot read the stored profile (docs/CORE-API.md). */
        const val CODE_STORAGE_CORRUPT = "storage_corrupt"

        private const val TAG = "kvn.vpn"

        /** The TUN's MTU; the engine gets the same (vpn.start "mtu"). */
        const val MTU = 1500
        private const val TUN_ADDRESS = "172.19.0.1"
        private const val TUN_PREFIX = 30

        // The TUN's DNS server: inside the TUN's /30, so it is on the TUN's
        // own link (never routed elsewhere, as on macOS). The engine answers
        // port 53 to it and refuses TCP 853 (vpn.start "tun_dns"), so
        // Private DNS "Automatic" falls back to plain DNS that the engine
        // answers (docs/M5.md, 8.2). It is not a DoH provider Chrome knows,
        // so Chrome does not switch to DoH by itself either.
        private const val TUN_DNS = "172.19.0.2"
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
            wantOn(s, false)
            val id = s.lastStartId
            s.worker.execute { s.stop(null, id, done) }
        }

        // "The tunnel should be up": set when it comes up, cleared when it
        // is turned off or stops by itself (not when the process dies).
        private const val PREFS = "vpn"
        private const val WANT_ON = "want_on"
        private const val LOCKDOWN = "lockdown"

        /**
         * Whether "Block connections without VPN" is on for this VPN:
         * from the service if it exists (isLockdownEnabled is a method of
         * the service), else as it last saw it; null if never known (the
         * VPN has not run yet, or Android before 10).
         */
        fun lockdown(context: Context): Boolean? {
            if (Build.VERSION.SDK_INT < 29) return null
            instance?.let { s -> return s.isLockdownEnabled }
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return if (prefs.contains(LOCKDOWN)) prefs.getBoolean(LOCKDOWN, false) else null
        }

        fun wantsOn(context: Context) =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(WANT_ON, false)

        private fun wantOn(context: Context, on: Boolean) {
            // commit, not apply: the process may die right after.
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(WANT_ON, on).commit()
        }

        /**
         * The app's language changed (AppLocale.set): the channel's name
         * and a running VPN's notification follow. Main thread.
         */
        fun languageChanged(context: Context) {
            createChannel(context)
            instance?.let { s -> s.worker.execute { s.refreshTexts() } }
        }

        fun createChannel(context: Context) {
            if (Build.VERSION.SDK_INT < 26) return
            val ch = NotificationChannel(CHANNEL, AppLocale.localized(context).getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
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
