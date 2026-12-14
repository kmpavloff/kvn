import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private(set) var coreBridge: CoreBridge?
  private(set) var platformBridge: PlatformBridge?
  private(set) var vpnBridge: VpnBridge?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    self.contentViewController = flutterViewController
    self.setContentSize(NSSize(width: 960, height: 720))
    self.contentMinSize = NSSize(width: 400, height: 560)
    self.center()

    RegisterGeneratedPlugins(registry: flutterViewController)
    let messenger = flutterViewController.engine.binaryMessenger
    coreBridge = CoreBridge(messenger: messenger)
    platformBridge = PlatformBridge(messenger: messenger, window: self)
    vpnBridge = VpnBridge(messenger: messenger)
    (NSApp.delegate as? AppDelegate)?.platformBridge = platformBridge

    super.awakeFromNib()
  }
}
