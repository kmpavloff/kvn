package ru.fourqube.kvn.app

import android.content.Intent
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private var core: CoreBridge? = null
    private var platform: PlatformBridge? = null
    private var vpn: VpnBridge? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        core = CoreBridge(applicationContext, messenger)
        platform = PlatformBridge(this, messenger)
        vpn = VpnBridge(this, messenger)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) platform?.onIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        platform?.onIntent(intent)
    }

    @Deprecated("Activity results of the pickers, the QR scanner and the VPN permission")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (platform?.onActivityResult(requestCode, resultCode, data) != true &&
            vpn?.onActivityResult(requestCode, resultCode) != true
        ) {
            @Suppress("DEPRECATION")
            super.onActivityResult(requestCode, resultCode, data)
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        core?.dispose()
        platform?.dispose()
        vpn?.dispose()
        core = null
        platform = null
        vpn = null
        super.cleanUpFlutterEngine(flutterEngine)
    }
}
