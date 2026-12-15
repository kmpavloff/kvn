package ru.fourqube.kvn.app

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.SystemClock
import android.util.Log

/**
 * Brings the VPN back after the app's process died with the tunnel up
 * (a crash, the low-memory killer). Runs in its own small process
 * (":watch", no Flutter, no Go core); [KvnVpnService] binds to it while
 * the tunnel is up and arms it with a binder of the main process. When
 * that binder dies, the watcher starts the service with ACTION_RESTORE;
 * the service reconnects without the UI if the user still wants the VPN
 * on.
 *
 * Why it is needed (Android 15, seen on the emulator, AOSP ActiveServices):
 * when the process dies, the kernel closes the TUN and the system's Vpn
 * unbinds from the VpnService at once (interfaceRemoved), before the
 * activity manager has handled the death. The unbind reaches a dead
 * process, and the activity manager detaches the service from it without
 * scheduling a restart (serviceProcessGoneLocked); the later death
 * handling no longer sees the service. So neither START_STICKY nor
 * Always-on VPN restarts it ("Scheduling restart" never appears; the
 * service record stays with app=null).
 *
 * Disarmed explicitly before an orderly stop; never by an unbind alone,
 * which may arrive before the death notice. At most [MAX_RESTORES]
 * restarts per [RESTORE_WINDOW_MS], so a tunnel that crashes the process
 * at once does not loop.
 */
class VpnWatch : Service() {
    private val main = Handler(Looper.getMainLooper())
    private var owner: IBinder? = null
    private val restores = ArrayDeque<Long>()

    private val death = IBinder.DeathRecipient { main.post { ownerDied() } }

    private val messenger = Messenger(Handler(Looper.getMainLooper()) { msg -> onMessage(msg); true })

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    // The binding goes away when the main process dies too; the death
    // notice decides.
    override fun onUnbind(intent: Intent?): Boolean = false

    private fun onMessage(msg: Message) {
        when (msg.what) {
            MSG_ARM -> {
                val b = msg.replyTo?.binder ?: return
                release()
                try {
                    b.linkToDeath(death, 0)
                    owner = b
                    Log.i(TAG, "armed")
                } catch (e: Exception) {
                    // Already dead: the process died between bind and arm.
                    owner = b
                    ownerDied()
                }
            }
            MSG_DISARM -> {
                release()
                Log.i(TAG, "disarmed")
            }
        }
    }

    private fun release() {
        owner?.let {
            try {
                it.unlinkToDeath(death, 0)
            } catch (e: Exception) {
                // not linked
            }
        }
        owner = null
    }

    private fun ownerDied() {
        if (owner == null) return
        owner = null
        val now = SystemClock.elapsedRealtime()
        while (restores.isNotEmpty() && now - restores.first() > RESTORE_WINDOW_MS) restores.removeFirst()
        if (restores.size >= MAX_RESTORES) {
            Log.w(TAG, "the app died ${restores.size} times in a row: not restoring")
            return
        }
        restores.addLast(now)
        Log.i(TAG, "the app died with the VPN on: restoring")
        val i = Intent(this, KvnVpnService::class.java).setAction(KvnVpnService.ACTION_RESTORE)
        try {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i) else startService(i)
        } catch (e: Exception) {
            Log.w(TAG, "restore: ${e.javaClass.simpleName}")
        }
    }

    companion object {
        const val MSG_ARM = 1
        const val MSG_DISARM = 2
        private const val TAG = "kvn.watch"
        private const val MAX_RESTORES = 3
        private const val RESTORE_WINDOW_MS = 10 * 60 * 1000L
    }
}
