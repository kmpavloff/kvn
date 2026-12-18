/// Error codes of the core (docs/CORE-API.md, section 2) plus the
/// bridge's own. The UI localizes by code; the message is English detail.
enum ErrorCode {
  badRequest('bad_request'),
  unknownMethod('unknown_method'),
  notFound('not_found'),
  ambiguous('ambiguous'),
  busy('busy'),
  cancelled('cancelled'),
  timeout('timeout'),
  closed('closed'),
  failed('failed'),
  internal('internal'),
  storage('storage'),
  wrongStorageKey('wrong_storage_key'),
  storageCorrupt('storage_corrupt'),
  notInitialized('not_initialized'),
  alreadyInitialized('already_initialized'),
  clientRevoked('client_revoked'),
  deviceLimit('device_limit'),
  noServers('no_servers'),
  serverUnreachable('server_unreachable'),
  notDelivered('not_delivered'),
  rejected('rejected'),
  deviceEnrolled('device_enrolled'),
  notRoot('not_root'),
  alreadyRevoked('already_revoked'),
  rootKeyIrrevocable('root_key_irrevocable'),
  foreignCluster('foreign_cluster'),
  sshAuthFailed('ssh_auth_failed'),
  noSudo('no_sudo'),
  hostKeyMismatch('host_key_mismatch'),
  identityPassphraseNeeded('identity_passphrase_needed'),
  identityPassphraseWrong('identity_passphrase_wrong'),
  identityUnsupported('identity_unsupported'),
  agentBinaryMissing('agent_binary_missing'),
  agentTooOld('agent_too_old'),
  agentNewer('agent_newer'),
  lastServer('last_server'),
  nodeRemoved('node_removed'),
  xrayUnavailable('xray_unavailable'),
  notEnrolled('not_enrolled'),
  alreadyEnrolled('already_enrolled'),
  inviteInvalid('invite_invalid'),
  inviteExpired('invite_expired'),
  inviteUsed('invite_used'),
  rateLimited('rate_limited'),
  pairingInvalid('pairing_invalid'),
  pairingExpired('pairing_expired'),
  pairingUsed('pairing_used'),
  alreadyAdmin('already_admin'),
  wrongCluster('wrong_cluster'),
  clockSkew('clock_skew'),
  adminKeyRefused('admin_key_refused'),
  noSshKey('no_ssh_key'),
  notAdmin('not_admin'),
  nodeRefused('node_refused'),
  noProfile('no_profile'),
  vpnRunning('vpn_running'),
  vpnStartFailed('vpn_start_failed'),
  limitExceeded('limit_exceeded'),
  listInvalid('list_invalid'),
  appsEmpty('apps_empty'),
  urlRefused('url_refused'),
  fetchFailed('fetch_failed'),

  /// Bridge: the platform could not provide the storage key.
  storageKeyUnavailable('storage_key_unavailable'),

  /// Bridge (system VPN): the user did not allow the VPN.
  vpnPermissionDenied('vpn_permission_denied'),

  /// Bridge (system VPN): the system did not create the TUN.
  vpnEstablishFailed('vpn_establish_failed'),

  /// Bridge (system VPN): the VPN service or dialog is unavailable.
  vpnUnavailable('vpn_unavailable'),

  /// Bridge (system VPN): the node says the device has no access (paused,
  /// revoked, over quota, expired); the profile shows why.
  accessDenied('access_denied'),

  /// A code this app version does not know.
  unknown('');

  const ErrorCode(this.wire);

  final String wire;

  static final Map<String, ErrorCode> _byWire = {
    for (final c in values)
      if (c.wire.isNotEmpty) c.wire: c,
  };

  static ErrorCode fromWire(String code) => _byWire[code] ?? unknown;
}

/// A failed call or operation of the core.
class CoreException implements Exception {
  CoreException(this.rawCode, this.message, {this.log = const [], this.network = '', this.clusterId = '', this.limit})
    : code = ErrorCode.fromWire(rawCode);

  final ErrorCode code;

  /// The code as the core sent it (kept for unknown codes).
  final String rawCode;

  /// English detail from the core; never contains passwords or keys.
  final String message;

  /// Progress and warning lines of the call, if any.
  final List<String> log;

  /// The managed network the failed call or operation worked on (its ID
  /// in `cluster.list`) and its cluster ID; empty when the call is not
  /// about a managed network (or the core is older than issue #17).
  final String network;
  final String clusterId;

  /// The limit a `limit_exceeded` exceeded (null from an older core: the
  /// message says it in words).
  final ErrorLimit? limit;

  @override
  String toString() => 'CoreException($rawCode: $message)';
}

/// `limit` of an error object: which limit (`domains`, `cidrs`,
/// `keywords`, `regexps`, `rules`, `lists`, `file_bytes`, `gzip_ratio`,
/// `packages`), the value and the limit.
class ErrorLimit {
  const ErrorLimit(this.what, this.value, this.max);

  static ErrorLimit? fromJson(Object? j) {
    if (j is! Map) return null;
    final what = j['what'];
    if (what is! String || what.isEmpty) return null;
    return ErrorLimit(what, (j['value'] as num?)?.toInt() ?? 0, (j['max'] as num?)?.toInt() ?? 0);
  }

  final String what;
  final int value;
  final int max;
}
