package ru.fourqube.kvn.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * "kvn/vpn": the system VPN for the UI. connect (asks Android for the VPN
 * permission when needed, then starts [KvnVpnService] and answers with
 * its outcome: the vpn.start envelope or an error envelope), disconnect
 * (the vpn.stop envelope), lockdown (whether Android blocks connections
 * without VPN, for the apps screen); "notice" calls to Dart when the
 * service stopped by itself (access lost, revoked by the system, start
 * without the UI failed).
 */
internal class VpnBridge(private val activity: Activity, messenger: BinaryMessenger) {
    private val channel = MethodChannel(messenger, "kvn/vpn")
    private var pendingConnect: MethodChannel.Result? = null

    private val notices: (Map<String, Any?>) -> Unit = { channel.invokeMethod("notice", it) }

    init {
        channel.setMethodCallHandler(::onCall)
        VpnNotices.listener = notices
    }

    private fun onCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "connect" -> connect(result)
            "disconnect" -> KvnVpnService.disconnect { result.success(it) }
            // "Block connections without VPN" (null: not known yet).
            "lockdown" -> result.success(KvnVpnService.lockdown(activity))
            else -> result.notImplemented()
        }
    }

    private fun connect(result: MethodChannel.Result) {
        if (pendingConnect != null) {
            result.success(CoreHolder.error("busy", "the VPN permission dialog is open"))
            return
        }
        val consent = try {
            VpnService.prepare(activity)
        } catch (e: Exception) {
            result.success(CoreHolder.error("vpn_unavailable", "VpnService.prepare: ${e.javaClass.simpleName}"))
            return
        }
        if (consent == null) {
            start(result)
            return
        }
        pendingConnect = result
        try {
            activity.startActivityForResult(consent, REQ_VPN)
        } catch (e: Exception) {
            pendingConnect = null
            result.success(CoreHolder.error("vpn_unavailable", "no VPN permission dialog: ${e.javaClass.simpleName}"))
        }
    }

    private fun start(result: MethodChannel.Result) = KvnVpnService.connect(activity.applicationContext) {
        result.success(it)
        askNotifications()
    }

    /** Returns true if the result was ours. */
    fun onActivityResult(requestCode: Int, resultCode: Int): Boolean {
        if (requestCode != REQ_VPN) return false
        val result = pendingConnect ?: return true
        pendingConnect = null
        if (resultCode == Activity.RESULT_OK) {
            start(result)
        } else {
            result.success(CoreHolder.error(KvnVpnService.CODE_PERMISSION, "the user did not allow the VPN"))
        }
        return true
    }

    // The VPN's notification (status, "Disconnect", why it stopped) needs
    // the notification permission on Android 13+. Asked once, after the
    // first connect (not together with the VPN dialog); the VPN works
    // without it (the notification is then only in the system's list of
    // running apps).
    private fun askNotifications() {
        if (Build.VERSION.SDK_INT < 33) return
        if (activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        val prefs = activity.getSharedPreferences("vpn", Activity.MODE_PRIVATE)
        if (prefs.getBoolean("asked_notifications", false)) return
        prefs.edit().putBoolean("asked_notifications", true).apply()
        activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
    }

    fun dispose() {
        channel.setMethodCallHandler(null)
        if (VpnNotices.listener === notices) VpnNotices.listener = null
        pendingConnect?.success(CoreHolder.error("cancelled", "the app window closed"))
        pendingConnect = null
    }

    companion object {
        private const val REQ_VPN = 7201
        private const val REQ_NOTIFICATIONS = 7202
    }
}
