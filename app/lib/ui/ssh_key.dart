import 'dart:convert';
import 'dart:typed_data';

final _pemBlock = RegExp(r'-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----');

/// Whether a pasted SSH private key is protected by a passphrase, so the
/// form asks for it before the core does. It looks only at the
/// unencrypted header: the cipher name of an OpenSSH key, the
/// `Proc-Type: 4,ENCRYPTED` header of a legacy PEM key. Formats the core
/// cannot read at all (encrypted PKCS#8) are not "encrypted" here: asking
/// for a passphrase would not help, the core explains instead.
bool sshKeyEncrypted(String text) {
  final m = _pemBlock.firstMatch(text);
  if (m == null) return false;
  final type = m.group(1)!;
  final body = m.group(2)!;
  if (type == 'OPENSSH PRIVATE KEY') {
    final cipher = _openSshCipher(body);
    return cipher != null && cipher != 'none';
  }
  return RegExp(r'^Proc-Type:\s*4,ENCRYPTED', multiLine: true).hasMatch(body);
}

const _magic = 'openssh-key-v1\x00';

/// The cipher name of an OpenSSH private key (PROTOCOL.key), or null if
/// the body does not parse.
String? _openSshCipher(String body) {
  final Uint8List b;
  try {
    b = base64.decode(body.replaceAll(RegExp(r'\s'), ''));
  } on FormatException {
    return null;
  }
  if (b.length < _magic.length + 4) return null;
  for (var i = 0; i < _magic.length; i++) {
    if (b[i] != _magic.codeUnitAt(i)) return null;
  }
  final n = ByteData.sublistView(b).getUint32(_magic.length);
  final start = _magic.length + 4;
  if (n > 64 || start + n > b.length) return null;
  return ascii.decode(b.sublist(start, start + n), allowInvalid: true);
}
