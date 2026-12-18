import 'package:material_ui/material_ui.dart';

import '../state/app_controller.dart';
import 'add_server.dart';
import 'common.dart';

/// "Set up my own server", step one: name the network (cluster.create);
/// then the add-server wizard.
class CreateClusterScreen extends StatefulWidget {
  const CreateClusterScreen({super.key, this.another = false});

  /// Create another network next to the ones this device manages (issue
  /// #17); without it an unfinished setup is continued instead.
  final bool another;

  @override
  State<CreateClusterScreen> createState() => _CreateClusterScreenState();
}

class _CreateClusterScreenState extends State<CreateClusterScreen> {
  late final TextEditingController _name = TextEditingController();
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final name = _name.text.trim().isEmpty ? context.l.clusterNameDefault : _name.text.trim();
    final app = AppScope.read(context);
    if (app.setupUnfinished && !widget.another) {
      // Started before and left without a server: go on with the server.
      await Navigator.of(context).pushReplacement(MaterialPageRoute<void>(builder: (_) => const AddServerScreen()));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await app.core.call('cluster.create', {'name': name});
      await app.reloadCluster();
      if (!mounted) return;
      Navigator.of(context).pushReplacement(MaterialPageRoute<void>(builder: (_) => const AddServerScreen()));
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.setupTitle)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l.setupIntroTitle, style: theme.textTheme.titleLarge),
                const SizedBox(height: 8),
                Text(l.setupIntro, style: theme.textTheme.bodyLarge),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(l.setupNeedTitle, style: theme.textTheme.titleSmall),
                        const SizedBox(height: 8),
                        Text(l.setupNeedText),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 24),
                TextField(
                  key: const Key('cluster.name'),
                  controller: _name,
                  textCapitalization: TextCapitalization.sentences,
                  decoration: InputDecoration(
                    labelText: l.clusterNameLabel,
                    hintText: l.clusterNameDefault,
                    helperText: l.clusterNameHelp,
                  ),
                  onSubmitted: (_) => _create(),
                ),
                if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
                const SizedBox(height: 24),
                FilledButton(
                  key: const Key('cluster.create'),
                  onPressed: _busy ? null : _create,
                  child: _busy ? const ButtonSpinner() : Text(l.continueAction),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
