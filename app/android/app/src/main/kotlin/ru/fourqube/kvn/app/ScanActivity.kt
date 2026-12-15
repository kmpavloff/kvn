package ru.fourqube.kvn.app

import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.LocaleList
import android.view.View
import android.view.WindowInsets
import com.journeyapps.barcodescanner.CaptureActivity

/**
 * The QR scanner of zxing-android-embedded, kept clear of the system bars
 * and display cutouts. Android 15 draws apps edge to edge, and the
 * library's layout does not handle insets: its prompt at the bottom ended
 * up under the navigation bar. Its own texts (an error about the camera)
 * are in the app's language (AppLocale).
 */
class ScanActivity : CaptureActivity() {
    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        // Android 13+ applies the per-app language by itself.
        val tag = AppLocale.get(base)
        if (Build.VERSION.SDK_INT < 33 && !tag.isNullOrEmpty()) {
            applyOverrideConfiguration(Configuration().apply { setLocales(LocaleList.forLanguageTags(tag)) })
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT < 30) return // not edge to edge there
        findViewById<View>(android.R.id.content)?.setOnApplyWindowInsetsListener { v, insets ->
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            v.setPadding(i.left, i.top, i.right, i.bottom)
            insets
        }
    }
}
