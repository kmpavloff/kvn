import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/ui/ssh_key.dart';

import 'fakes.dart';

void main() {
  test('encrypted keys are recognised by their header', () {
    expect(sshKeyEncrypted(testOpenSshKey('aes256-ctr')), isTrue);
    expect(sshKeyEncrypted(testOpenSshKey('chacha20-poly1305@openssh.com')), isTrue);
    expect(sshKeyEncrypted(testOpenSshKey('none')), isFalse);
    expect(
      sshKeyEncrypted(
        '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n',
      ),
      isTrue,
    );
    expect(sshKeyEncrypted('-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n'), isFalse);
    // The core cannot read it at all; a passphrase would not help.
    expect(
      sshKeyEncrypted('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n'),
      isFalse,
    );
    expect(sshKeyEncrypted('-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n-----END OPENSSH PRIVATE KEY-----'), isFalse);
    expect(sshKeyEncrypted(''), isFalse);
    expect(sshKeyEncrypted('ssh-ed25519 AAAA user@host'), isFalse);
  });

  test('keys written by ssh-keygen, when it is installed', () async {
    final dir = await Directory.systemTemp.createTemp('kvn-key-');
    addTearDown(() => dir.delete(recursive: true));
    Future<String?> keygen(String name, List<String> args) async {
      final f = '${dir.path}/$name';
      try {
        final r = await Process.run('ssh-keygen', ['-q', '-C', '', '-f', f, ...args]);
        if (r.exitCode != 0) return null;
      } on ProcessException {
        return null;
      }
      return File(f).readAsString();
    }

    final enc = await keygen('enc', ['-t', 'ed25519', '-N', 'test-phrase']);
    if (enc == null) {
      markTestSkipped('ssh-keygen not available');
      return;
    }
    expect(sshKeyEncrypted(enc), isTrue);
    expect(sshKeyEncrypted((await keygen('plain', ['-t', 'ed25519', '-N', '']))!), isFalse);
    expect(
      sshKeyEncrypted((await keygen('pem', ['-t', 'rsa', '-b', '2048', '-m', 'PEM', '-N', 'test-phrase']))!),
      isTrue,
    );
    expect(sshKeyEncrypted((await keygen('pem-plain', ['-t', 'rsa', '-b', '2048', '-m', 'PEM', '-N', '']))!), isFalse);
  });
}
