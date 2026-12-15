package ru.fourqube.kvn.app

import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList

/**
 * The app's language for its native texts (the VPN's notifications and
 * their channel, the QR scanner): the one chosen in the app's settings,
 * or the system's. The Flutter UI has the same setting (ui-settings.json)
 * and tells it here ("kvn/platform" setAppLanguage); the native side must
 * know it on its own, because the VPN service also runs without the UI
 * (Always-on, a restore after the process died).
 *
 * - Android 13+: the system's per-app language (LocaleManager). The
 *   system keeps it, applies it to every context of the app and lists it
 *   in Settings → Apps → kvn → Language (res/xml/locales_config.xml),
 *   where the user can change it too; the UI then follows (appLanguage).
 * - Older: a preference; texts are read through a configuration context
 *   with that locale ([localized]).
 *
 * The preference is kept on Android 13+ too: it tells "never set" (an
 * install from before this setting, whose language the UI then sends)
 * from "the system's".
 */
internal object AppLocale {
    private const val PREFS = "ui"
    private const val KEY = "language"

    /**
     * The language tag; "" for the system's; null if it was never set.
     */
    fun get(context: Context): String? {
        if (Build.VERSION.SDK_INT >= 33) {
            val locales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
            if (locales != null && !locales.isEmpty) return locales.get(0).toLanguageTag()
            return if (prefs(context).contains(KEY)) "" else null
        }
        val p = prefs(context)
        return if (p.contains(KEY)) p.getString(KEY, "") ?: "" else null
    }

    /** Sets the language ("" = the system's). */
    fun set(context: Context, tag: String) {
        // commit, not apply: a VPN service may read it in a moment.
        prefs(context).edit().putString(KEY, tag).commit()
        if (Build.VERSION.SDK_INT >= 33) {
            context.getSystemService(LocaleManager::class.java)?.applicationLocales =
                if (tag.isEmpty()) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
        }
        cached = null
    }

    @Volatile
    private var cached: Pair<String, Context>? = null

    /**
     * A context whose resources are in the app's language. On Android
     * 13+ the system has applied it already, but only after a moment
     * when it was just changed; a configuration context is exact.
     */
    fun localized(context: Context): Context {
        val tag = get(context)
        if (tag.isNullOrEmpty()) return context
        cached?.let { (t, c) -> if (t == tag) return c }
        val config = Configuration(context.resources.configuration)
        config.setLocales(LocaleList.forLanguageTags(tag))
        val c = context.applicationContext.createConfigurationContext(config)
        cached = tag to c
        return c
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
