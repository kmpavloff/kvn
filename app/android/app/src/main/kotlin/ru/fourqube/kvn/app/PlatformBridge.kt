package ru.fourqube.kvn.app

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanIntentResult
import com.journeyapps.barcodescanner.ScanOptions
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.text.Collator
import java.util.concurrent.Executors

/**
 * "kvn/platform": what the UI needs from the system besides the core —
 * app info, picking a file (text or a QR image), scanning a QR code with
 * the camera, sharing and saving text, kvn:// links opened by the
 * system, the app's language for native texts (AppLocale), and the apps
 * the user can send around the VPN or through it (docs/M5.md, 10.1).
 */
internal class PlatformBridge(private val activity: Activity, messenger: BinaryMessenger) {
    private val main = Handler(Looper.getMainLooper())
    private val channel = MethodChannel(messenger, "kvn/platform")
    private var pendingResult: MethodChannel.Result? = null
    private var pendingSaveText: String? = null
    private var pendingMaxBytes = MAX_TEXT
    private var pendingLink: String? = null

    init {
        channel.setMethodCallHandler(::onCall)
    }

    private fun onCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "appInfo" -> result.success(appInfo())
            // The app's language for native texts (AppLocale).
            "appLanguage" -> result.success(AppLocale.get(activity))
            "setAppLanguage" -> {
                AppLocale.set(activity, call.argument<String>("code") ?: "")
                KvnVpnService.languageChanged(activity.applicationContext)
                result.success(null)
            }
            // Apps with a home screen icon (the manifest's <queries>), without
            // icons: label and package, off the main thread.
            "installedApps" -> io.execute {
                val out = try {
                    installedApps()
                } catch (e: Exception) {
                    emptyList()
                }
                main.post { result.success(out) }
            }
            // One app's icon as PNG, at most [size] pixels square; asked per
            // visible row, drawn off the main thread, cached.
            "appIcon" -> {
                val pkg = call.argument<String>("package") ?: ""
                val size = (call.argument<Int>("size") ?: ICON_DEFAULT).coerceIn(ICON_MIN, ICON_MAX)
                icons.execute {
                    val png = try {
                        appIcon(pkg, size)
                    } catch (e: Exception) {
                        null
                    }
                    main.post { result.success(png) }
                }
            }
            "takeLink" -> {
                result.success(pendingLink)
                pendingLink = null
            }
            "pickFile" -> {
                // Larger texts on request (imported route lists), up to a cap.
                if (pendingResult == null) pendingMaxBytes = (call.argument<Int>("maxBytes") ?: 0).let { if (it > 0) it.coerceAtMost(MAX_TEXT_CAP) else MAX_TEXT }
                startForResult(result, REQ_PICK) {
                    Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                }
            }
            "scanQr" -> startForResult(result, REQ_SCAN) {
                val options = ScanOptions()
                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setBeepEnabled(false)
                    .setOrientationLocked(false)
                    .setPrompt(call.argument<String>("prompt") ?: "")
                    .setCaptureActivity(ScanActivity::class.java)
                ScanContract().createIntent(activity, options)
            }
            "shareText" -> {
                val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                    .putExtra(Intent.EXTRA_TEXT, call.argument<String>("text") ?: "")
                call.argument<String>("subject")?.let { send.putExtra(Intent.EXTRA_SUBJECT, it) }
                activity.startActivity(Intent.createChooser(send, call.argument<String>("title")))
                result.success(true)
            }
            "saveText" -> {
                pendingSaveText = call.argument<String>("text") ?: ""
                startForResult(result, REQ_SAVE) {
                    Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType(call.argument<String>("mimeType") ?: "text/plain")
                        .putExtra(Intent.EXTRA_TITLE, call.argument<String>("fileName") ?: "kvn.txt")
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun startForResult(result: MethodChannel.Result, code: Int, intent: () -> Intent) {
        if (pendingResult != null) {
            result.error("busy", "another picker is open", null)
            return
        }
        pendingResult = result
        try {
            activity.startActivityForResult(intent(), code)
        } catch (e: Exception) {
            pendingResult = null
            result.error("unavailable", e.message, null)
        }
    }

    /** Returns true if the result was ours. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode !in listOf(REQ_PICK, REQ_SCAN, REQ_SAVE)) return false
        val result = pendingResult ?: return true
        pendingResult = null
        when (requestCode) {
            REQ_SCAN -> result.success(ScanIntentResult.parseActivityResult(resultCode, data).contents)
            REQ_PICK -> {
                val uri = data?.data
                if (resultCode != Activity.RESULT_OK || uri == null) {
                    result.success(null)
                } else {
                    val max = pendingMaxBytes
                    io.execute { readPicked(uri, max, result) }
                }
            }
            REQ_SAVE -> {
                val uri = data?.data
                val text = pendingSaveText ?: ""
                pendingSaveText = null
                if (resultCode != Activity.RESULT_OK || uri == null) {
                    result.success(false)
                } else {
                    io.execute {
                        val ok = try {
                            activity.contentResolver.openOutputStream(uri, "wt")?.use { it.write(text.toByteArray()) } != null
                        } catch (e: Exception) {
                            false
                        }
                        main.post { result.success(ok) }
                    }
                }
            }
        }
        return true
    }

    // A picked file: an image is decoded as a QR code, anything else is
    // read as text (at most [max] bytes).
    private fun readPicked(uri: Uri, max: Int, result: MethodChannel.Result) {
        val out: Map<String, Any?> = try {
            val type = activity.contentResolver.getType(uri) ?: ""
            if (type.startsWith("image/")) {
                mapOf("kind" to "image", "text" to decodeQr(uri))
            } else {
                val bytes = activity.contentResolver.openInputStream(uri)?.use { input ->
                    val buf = ByteArray(max + 1)
                    var n = 0
                    while (n < buf.size) {
                        val r = input.read(buf, n, buf.size - n)
                        if (r < 0) break
                        n += r
                    }
                    buf.copyOf(n)
                } ?: ByteArray(0)
                if (bytes.size > max) mapOf("kind" to "too_large", "text" to null)
                else mapOf("kind" to "text", "text" to String(bytes, Charsets.UTF_8))
            }
        } catch (e: Exception) {
            mapOf("kind" to "error", "text" to null)
        }
        main.post { result.success(out) }
    }

    private fun decodeQr(uri: Uri): String? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        activity.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (bounds.outWidth / sample > 2048 || bounds.outHeight / sample > 2048) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val bitmap: Bitmap = activity.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, opts)
        } ?: return null
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val source = RGBLuminanceSource(bitmap.width, bitmap.height, pixels)
        val hints = mapOf<DecodeHintType, Any>(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
        )
        // Dark-on-light first, then light-on-dark (e.g. a dark-theme screenshot).
        for (candidate in listOf(source, source.invert())) {
            try {
                return MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(candidate)), hints).text
            } catch (e: NotFoundException) {
                // try the next
            }
        }
        return null
    }

    /** A kvn:// link from the system (launch or new intent). */
    fun onIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (intent.action != Intent.ACTION_VIEW || data.scheme != "kvn") return
        pendingLink = data.toString()
        channel.invokeMethod("linkAvailable", null)
    }

    private fun appInfo(): Map<String, Any?> {
        val pm = activity.packageManager
        @Suppress("DEPRECATION")
        val pkg = pm.getPackageInfo(activity.packageName, 0)
        @Suppress("DEPRECATION")
        val build = if (Build.VERSION.SDK_INT >= 28) pkg.longVersionCode else pkg.versionCode.toLong()
        return mapOf(
            "name" to activity.applicationInfo.loadLabel(pm).toString(),
            "version" to (pkg.versionName ?: ""),
            "build" to build.toString(),
            "platform" to "android",
            "os" to "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "canScanQr" to true,
            // The connect button starts the system VPN (KvnVpnService).
            "systemVpn" to true,
            // Private directory for the UI's own settings (language).
            "settingsDir" to activity.filesDir.absolutePath,
        )
    }

    private fun installedApps(): List<Map<String, String>> {
        val pm = activity.packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val found = pm.queryIntentActivities(launcher, 0)
        val seen = HashSet<String>()
        val out = ArrayList<Map<String, String>>()
        for (ri in found) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == activity.packageName || !seen.add(pkg)) continue
            val label = try {
                ri.activityInfo.applicationInfo.loadLabel(pm).toString()
            } catch (e: Exception) {
                pkg
            }
            out.add(mapOf("package" to pkg, "label" to label.ifBlank { pkg }))
        }
        val collator = Collator.getInstance()
        out.sortWith { a, b -> collator.compare(a["label"], b["label"]) }
        return out
    }

    private fun appIcon(pkg: String, size: Int): ByteArray? {
        val key = "$pkg@$size"
        iconCache.get(key)?.let { return it }
        val pm = activity.packageManager
        val drawable = try {
            pm.getApplicationIcon(pkg)
        } catch (e: PackageManager.NameNotFoundException) {
            return null
        }
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        drawable.setBounds(0, 0, size, size)
        drawable.draw(Canvas(bitmap))
        val png = ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
            out.toByteArray()
        }
        bitmap.recycle()
        iconCache.put(key, png)
        return png
    }

    fun dispose() {
        channel.setMethodCallHandler(null)
    }

    companion object {
        private const val REQ_PICK = 7101
        private const val REQ_SCAN = 7102
        private const val REQ_SAVE = 7103
        private const val MAX_TEXT = 64 * 1024

        // The largest text the UI may ask for (route lists: the core takes
        // up to 8 MiB, docs/M5.md 6.3).
        private const val MAX_TEXT_CAP = 8 * 1024 * 1024
        private val io = Executors.newSingleThreadExecutor()

        // App icons: drawn on their own small pool (a long list scrolls
        // without waiting for file work), at most ICON_MAX pixels, kept in
        // a cache bounded by bytes.
        private const val ICON_MIN = 16
        private const val ICON_MAX = 192
        private const val ICON_DEFAULT = 96
        private val icons = Executors.newFixedThreadPool(2)
        private val iconCache = object : LruCache<String, ByteArray>(4 * 1024 * 1024) {
            override fun sizeOf(key: String, value: ByteArray) = value.size
        }
    }
}
