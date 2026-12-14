package ru.fourqube.kvn.app

import android.content.Context
import android.os.Build
import io.flutter.FlutterInjector
import java.io.File

/**
 * Files the admin side of the core needs to set up a server: the
 * kvn-agent binaries (gzip) and, if the build bundles them, the node's
 * xray archives. They ship as Flutter assets (assets/node/, filled by
 * `make app-assets`) and are copied out of the APK into the app's files
 * directory on first need, because the core reads plain files
 * (agent_dir, xray_dir). Nothing is copied for a device that only uses
 * an invite.
 */
internal object NodeAssets {
    private val groups = listOf("agents", "xray")

    fun root(context: Context) = File(context.filesDir, "node")
    fun agentDir(context: Context) = File(root(context), "agents")
    fun xrayDir(context: Context) = File(root(context), "xray")

    /** Names of the bundled files of a group (without the placeholder). */
    fun bundled(context: Context, group: String): List<String> {
        val key = FlutterInjector.instance().flutterLoader().getLookupKeyForAsset("assets/node/$group")
        return (context.assets.list(key) ?: emptyArray()).filter { !it.startsWith(".") }.sorted()
    }

    /**
     * Copies the bundled files into agentDir/xrayDir unless this install
     * already did. Returns the file names per group.
     */
    @Synchronized
    fun unpack(context: Context): Map<String, List<String>> {
        val stampFile = File(root(context), ".stamp")
        val stamp = installStamp(context)
        val upToDate = stampFile.exists() && stampFile.readText() == stamp
        val out = mutableMapOf<String, List<String>>()
        for (group in groups) {
            val names = bundled(context, group)
            val dir = File(root(context), group)
            if (!upToDate) {
                dir.deleteRecursively()
                dir.mkdirs()
                val loader = FlutterInjector.instance().flutterLoader()
                for (name in names) {
                    val tmp = File(dir, "$name.part")
                    context.assets.open(loader.getLookupKeyForAsset("assets/node/$group/$name")).use { input ->
                        tmp.outputStream().use { input.copyTo(it) }
                    }
                    if (!tmp.renameTo(File(dir, name))) throw IllegalStateException("cannot unpack $name")
                }
            }
            out[group] = names
        }
        if (!upToDate) stampFile.writeText(stamp)
        return out
    }

    // Changes with every install or update of the APK.
    private fun installStamp(context: Context): String {
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        val info = if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageInfo(context.packageName, android.content.pm.PackageManager.PackageInfoFlags.of(0))
        } else {
            pm.getPackageInfo(context.packageName, 0)
        }
        return "${info.lastUpdateTime}"
    }
}
