import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../state/app_controller.dart';
import 'common.dart';
import 'ssh_key.dart';

/// How to log in to one server over SSH: what the add-server and the
/// recovery forms ask for. It holds the text of the fields; the owner
/// decides how long the secrets stay (see [clearSecrets]) and disposes it.
class SshLogin {
  final host = TextEditingController();
  final port = TextEditingController(text: '22');
  final user = TextEditingController(text: 'root');
  final password = TextEditingController();
  final key = TextEditingController();
  final passphrase = TextEditingController();

  /// Log in with a private key rather than a password.
  bool useKey = false;
  bool showPassword = false;
  bool showPassphrase = false;

  /// The core asked for a passphrase the form did not see the key needs.
  bool askPassphrase = false;

  /// Why the core refused the passphrase (missing or wrong).
  String? passphraseError;

  bool get keyEncrypted => sshKeyEncrypted(key.text);

  bool get passphraseShown => useKey && (askPassphrase || keyEncrypted);

  String get hostText => host.text.trim();

  /// The login fields of a request (docs/CORE-API.md, `server.add` and
  /// `cluster.recover`): `host`, `port`, `user`, and `password` or
  /// `identity_pem` with `identity_passphrase`.
  Map<String, Object?> request() {
    final k = useKey ? key.text.trim() : '';
    return {
      'host': host.text.trim(),
      'port': int.tryParse(port.text.trim()) ?? 22,
      'user': user.text.trim().isEmpty ? 'root' : user.text.trim(),
      if (!useKey && password.text.isNotEmpty) 'password': password.text,
      if (k.isNotEmpty) 'identity_pem': '$k\n',
      if (k.isNotEmpty && passphraseShown && passphrase.text.isNotEmpty) 'identity_passphrase': passphrase.text,
    };
  }

  /// Forgets the password, the key and the passphrase.
  void clearSecrets() {
    password.clear();
    key.clear();
    passphrase.clear();
  }

  void dispose() {
    for (final c in [host, port, user, password, key, passphrase]) {
      c.dispose();
    }
  }
}

/// The fields of an [SshLogin]: address, user and port, then a password
/// or a key (pasted or from a file) with a passphrase field when the key
/// is encrypted. Field keys are `<keyPrefix>.host`, `.user`, `.port`,
/// `.password`, `.key`, `.passphrase`.
class SshLoginFields extends StatefulWidget {
  const SshLoginFields({super.key, required this.login, this.keyPrefix = 'server', this.passwordHelp});

  final SshLogin login;
  final String keyPrefix;

  /// The password field's hint (default: the add-server one).
  final String? passwordHelp;

  @override
  State<SshLoginFields> createState() => _SshLoginFieldsState();
}

class _SshLoginFieldsState extends State<SshLoginFields> {
  SshLogin get _l => widget.login;

  Key _k(String name) => Key('${widget.keyPrefix}.$name');

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    String? required(String? v) => (v == null || v.trim().isEmpty) ? l.fieldRequired : null;
    String? port(String? v) {
      final n = int.tryParse((v ?? '').trim());
      return n == null || n < 1 || n > 65535 ? l.fieldPort : null;
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextFormField(
          key: _k('host'),
          controller: _l.host,
          autocorrect: false,
          enableSuggestions: false,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(labelText: l.serverHost, hintText: '203.0.113.5'),
          validator: required,
        ),
        const SizedBox(height: 16),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              flex: 2,
              child: TextFormField(
                key: _k('user'),
                controller: _l.user,
                autocorrect: false,
                enableSuggestions: false,
                decoration: InputDecoration(labelText: l.serverUser, helperText: l.serverUserHelp),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: TextFormField(
                key: _k('port'),
                controller: _l.port,
                keyboardType: TextInputType.number,
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                decoration: InputDecoration(labelText: l.serverSshPort),
                validator: port,
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        SegmentedButton<bool>(
          segments: [
            ButtonSegment(value: false, label: Text(l.serverAuthPassword), icon: const Icon(Icons.password)),
            ButtonSegment(value: true, label: Text(l.serverAuthKey), icon: const Icon(Icons.key)),
          ],
          selected: {_l.useKey},
          onSelectionChanged: (s) => setState(() => _l.useKey = s.first),
        ),
        const SizedBox(height: 16),
        if (!_l.useKey)
          TextFormField(
            key: _k('password'),
            controller: _l.password,
            obscureText: !_l.showPassword,
            autocorrect: false,
            enableSuggestions: false,
            enableIMEPersonalizedLearning: false,
            autofillHints: const <String>[],
            decoration: InputDecoration(
              labelText: l.serverPassword,
              helperText: widget.passwordHelp ?? l.serverPasswordHelp,
              helperMaxLines: 3,
              suffixIcon: IconButton(
                tooltip: _l.showPassword ? l.hidePassword : l.showPassword,
                icon: Icon(_l.showPassword ? Icons.visibility_off : Icons.visibility),
                onPressed: () => setState(() => _l.showPassword = !_l.showPassword),
              ),
            ),
          )
        else ...[
          TextFormField(
            key: _k('key'),
            controller: _l.key,
            minLines: 3,
            maxLines: 6,
            autocorrect: false,
            enableSuggestions: false,
            enableIMEPersonalizedLearning: false,
            style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
            decoration: InputDecoration(
              labelText: l.serverKey,
              helperText: l.serverKeyHelp,
              helperMaxLines: 3,
              hintText: '-----BEGIN OPENSSH PRIVATE KEY-----',
            ),
            // Shows or hides the passphrase field.
            onChanged: (_) => setState(() {}),
          ),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: () async {
                final picked = await AppScope.read(context).platform.pickFile();
                if (mounted && picked?.kind == 'text' && picked!.text != null) {
                  setState(() => _l.key.text = picked.text!.trim());
                }
              },
              icon: const Icon(Icons.file_open_outlined),
              label: Text(l.serverKeyFromFile),
            ),
          ),
          if (_l.passphraseShown)
            TextFormField(
              key: _k('passphrase'),
              controller: _l.passphrase,
              obscureText: !_l.showPassphrase,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              autofillHints: const <String>[],
              decoration: InputDecoration(
                labelText: l.serverKeyPassphrase,
                helperText: l.serverKeyPassphraseHelp,
                helperMaxLines: 3,
                errorText: _l.passphraseError,
                errorMaxLines: 3,
                suffixIcon: IconButton(
                  tooltip: _l.showPassphrase ? l.hidePassphrase : l.showPassphrase,
                  icon: Icon(_l.showPassphrase ? Icons.visibility_off : Icons.visibility),
                  onPressed: () => setState(() => _l.showPassphrase = !_l.showPassphrase),
                ),
              ),
              validator: (v) => _l.keyEncrypted && (v == null || v.isEmpty) ? l.fieldRequired : null,
              onChanged: (_) {
                if (_l.passphraseError != null) setState(() => _l.passphraseError = null);
              },
            ),
        ],
      ],
    );
  }
}
