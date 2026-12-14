import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  var platformBridge: PlatformBridge? {
    didSet {
      if let bridge = platformBridge {
        for url in pendingURLs { bridge.receive(url) }
        pendingURLs.removeAll()
      }
    }
  }
  private var pendingURLs: [URL] = []

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  // kvn:// invite links (CFBundleURLTypes in Info.plist).
  override func application(_ application: NSApplication, open urls: [URL]) {
    for url in urls {
      if let bridge = platformBridge { bridge.receive(url) } else { pendingURLs.append(url) }
    }
  }

  override func applicationWillTerminate(_ notification: Notification) {
    CoreHolder.shared.close()
  }
}
