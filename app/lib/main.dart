import 'package:material_ui/material_ui.dart';

import 'app.dart';
import 'core/kvn_core.dart';
import 'core/transport.dart';
import 'platform.dart';
import 'state/app_controller.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final controller = AppController(core: KvnCore(ChannelTransport()), platform: ChannelPlatformServices());
  runApp(KvnApp(controller: controller));
  controller.start();
}
