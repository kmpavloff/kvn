import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private(set) var coreBridge: CoreBridge?
  private(set) var platformBridge: PlatformBridge?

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
    (NSApp.delegate as? AppDelegate)?.platformBridge = platformBridge

    super.awakeFromNib()
  }
}
