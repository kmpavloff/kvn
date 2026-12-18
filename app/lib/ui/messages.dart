import 'package:intl/intl.dart';

import '../core/kvn_core.dart';
import '../l10n/app_localizations.dart';
import 'format.dart';

/// A plain-language sentence for an error; [CoreException.message] is
/// technical English and is shown only as "details".
String errorText(AppLocalizations l, Object error) {
  if (error is! CoreException) return l.errUnexpected;
  return switch (error.code) {
    ErrorCode.badRequest => l.errBadRequest,
    ErrorCode.notFound => l.errNotFound,
    ErrorCode.ambiguous => l.errAmbiguous,
    ErrorCode.busy => l.errBusy,
    ErrorCode.cancelled => l.errCancelled,
    ErrorCode.timeout => l.errTimeout,
    ErrorCode.storage => l.errStorage,
    ErrorCode.wrongStorageKey => l.errWrongStorageKey,
    ErrorCode.storageCorrupt => l.errStorageCorrupt,
    ErrorCode.storageKeyUnavailable => l.errStorageKeyUnavailable,
    ErrorCode.notInitialized => l.errNotInitialized,
    ErrorCode.alreadyInitialized => l.errAlreadyInitialized,
    ErrorCode.clientRevoked => l.errClientRevoked,
    ErrorCode.deviceLimit => l.errDeviceLimit,
    ErrorCode.noServers => l.errNoServers,
    ErrorCode.serverUnreachable => l.errServerUnreachable,
    ErrorCode.notDelivered => l.errNotDelivered,
    ErrorCode.rejected => l.errRejected,
    ErrorCode.deviceEnrolled => l.errDeviceEnrolled,
    ErrorCode.notRoot => l.errNotRoot,
    ErrorCode.alreadyRevoked => l.errAlreadyRevoked,
    ErrorCode.rootKeyIrrevocable => l.errRootKeyIrrevocable,
    ErrorCode.foreignCluster => l.errForeignCluster,
    ErrorCode.sshAuthFailed => l.errSshAuthFailed,
    ErrorCode.noSudo => l.errNoSudo,
    ErrorCode.hostKeyMismatch => l.errHostKeyMismatch,
    ErrorCode.identityPassphraseNeeded => l.errIdentityPassphraseNeeded,
    ErrorCode.identityPassphraseWrong => l.errIdentityPassphraseWrong,
    ErrorCode.identityUnsupported => l.errIdentityUnsupported,
    ErrorCode.agentBinaryMissing => l.errAgentBinaryMissing,
    ErrorCode.agentTooOld => l.errAgentTooOld,
    ErrorCode.agentNewer => l.errAgentNewer,
    ErrorCode.lastServer => l.errLastServer,
    ErrorCode.nodeRemoved => l.errNodeRemoved,
    ErrorCode.xrayUnavailable => l.errXrayUnavailable,
    ErrorCode.notEnrolled => l.errNotEnrolled,
    ErrorCode.alreadyEnrolled => l.errAlreadyEnrolled,
    ErrorCode.inviteInvalid => l.errInviteInvalid,
    ErrorCode.inviteExpired => l.errInviteExpired,
    ErrorCode.inviteUsed => l.errInviteUsed,
    ErrorCode.rateLimited => l.errRateLimited,
    ErrorCode.nodeRefused => l.errNodeRefused,
    ErrorCode.pairingInvalid => l.errPairingInvalid,
    ErrorCode.pairingExpired => l.errPairingExpired,
    ErrorCode.pairingUsed => l.errPairingUsed,
    ErrorCode.alreadyAdmin => l.errAlreadyAdmin,
    ErrorCode.wrongCluster => l.errWrongCluster,
    ErrorCode.clockSkew => l.errClockSkew,
    ErrorCode.adminKeyRefused => l.errAdminKeyRefused,
    ErrorCode.noSshKey => l.errNoSshKey,
    ErrorCode.notAdmin => l.errNotAdmin,
    ErrorCode.vpnRunning => l.errVpnRunning,
    ErrorCode.vpnStartFailed => l.errVpnStartFailed,
    ErrorCode.vpnPermissionDenied => l.errVpnPermissionDenied,
    ErrorCode.vpnEstablishFailed => l.errVpnEstablishFailed,
    ErrorCode.vpnUnavailable => l.errVpnUnavailable,
    ErrorCode.accessDenied => l.errAccessDenied,
    ErrorCode.closed => l.errClosed,
    ErrorCode.limitExceeded => error.limit != null ? limitText(l, error.limit!) : routingLimitText(l, error.message),
    ErrorCode.listInvalid => l.errListInvalid,
    ErrorCode.appsEmpty => l.errAppsEmpty,
    ErrorCode.urlRefused => l.errUrlRefused,
    ErrorCode.fetchFailed => l.errFetchFailed,
    _ => l.errFailed,
  };
}

/// A split tunnelling limit (`limit_exceeded` with its `limit`) in plain
/// words.
String limitText(AppLocalizations l, ErrorLimit limit) {
  final n = NumberFormat.decimalPattern(l.localeName).format(limit.max);
  return switch (limit.what) {
    'domains' => l.limitDomains(n),
    'cidrs' => l.limitCidrs(n),
    'keywords' => l.limitKeywords(n),
    'regexps' => l.limitRegexps(n),
    'rules' => l.limitRules(n),
    'lists' => l.limitLists(n),
    'file_bytes' => l.limitFile(formatBytes(l, limit.max)),
    'gzip_ratio' => l.limitGzipRatio,
    'packages' => l.limitApps(n),
    _ => l.errLimitExceeded,
  };
}

/// A split tunnelling limit (`limit_exceeded`) of an older core (no
/// `limit`) in plain words. Its message names the limit as "N what, more
/// than the limit of M" (profile.LimitError); an unknown one gets the
/// general sentence.
String routingLimitText(AppLocalizations l, String message) {
  final m = RegExp(r'(\d+) ([a-z ]+), more than the limit of (\d+)').firstMatch(message);
  if (m == null) return l.errLimitExceeded;
  final max = int.parse(m.group(3)!);
  final n = NumberFormat.decimalPattern(l.localeName).format(max);
  return switch (m.group(2)) {
    'domains' => l.limitDomains(n),
    'cidrs' => l.limitCidrs(n),
    'keyword entries' => l.limitKeywords(n),
    'regexp entries' => l.limitRegexps(n),
    'entries in my sites' => l.limitRules(n),
    'lists' => l.limitLists(n),
    'bytes' => l.limitFile(formatBytes(l, max)),
    'apps' => l.limitApps(n),
    _ => l.errLimitExceeded,
  };
}

/// Why the client's access does not work, in plain words.
String reasonText(AppLocalizations l, String state, String reason) {
  switch (reason) {
    case 'client_paused':
      return l.reasonClientPaused;
    case 'client_revoked':
      return l.reasonClientRevoked;
    case 'device_revoked':
      return l.reasonDeviceRevoked;
    case 'device_reset':
      return l.reasonDeviceReset;
    case 'expired':
      return l.reasonExpired;
    case 'quota_exceeded':
      return l.reasonQuotaExceeded;
    case 'device_limit':
      return l.reasonDeviceLimit;
    case 'policy_missing':
    case 'client_missing':
      return l.reasonSetupIncomplete;
  }
  return switch (state) {
    'paused' => l.reasonClientPaused,
    'revoked' => l.reasonDeviceRevoked,
    'expired' => l.reasonExpired,
    'over_quota' => l.reasonQuotaExceeded,
    _ => l.reasonUnknown,
  };
}

/// Title of a setup step (docs/CORE-API.md, section 4); falls back to
/// the core's English title.
String stepTitle(AppLocalizations l, String step, String fallback) => switch (step) {
  'connect' => l.stepConnect,
  'root-access' => l.stepRootAccess,
  'os' => l.stepOs,
  'existing' => l.stepExisting,
  'packages' => l.stepPackages,
  'auto-upgrades' => l.stepAutoUpgrades,
  'bbr' => l.stepBbr,
  'ssh-key' => l.stepSshKey,
  'ssh-harden' => l.stepSshHarden,
  'firewall' => l.stepFirewall,
  'fail2ban' => l.stepFail2ban,
  'xray' => l.stepXray,
  'agent' => l.stepAgent,
  'units' => l.stepUnits,
  'init' => l.stepInit,
  'start' => l.stepStart,
  'records' => l.stepRecords,
  'self-check' => l.stepSelfCheck,
  'reroot' => l.stepReroot,
  'peers' => l.stepPeers,
  _ => fallback.isNotEmpty ? fallback : step,
};

/// The detail of a setup step in the app's language: by its message ID
/// and values (docs/CORE-API.md, section 4, "Сообщения шагов"); falls
/// back to the core's English message (no ID: an unexpected error or a
/// command's output; an ID of a newer core).
String stepMessage(AppLocalizations l, StepProgress s) => stepMessageText(l, s.messageId, s.messageArgs) ?? s.message;

/// The translation of a step message ID, or null if the app does not
/// know it.
String? stepMessageText(AppLocalizations l, String id, Map<String, String> args) {
  String a(String name) => args[name] ?? '';
  // "22,443" reads as a decimal number in Russian.
  String ports() => a('ports').split(',').join(', ');
  String pending() => a('pending');
  return switch (id) {
    'connect.root' => l.smConnectRoot(a('address')),
    'connect.cluster_key' => l.smConnectClusterKey(a('address')),
    'connect.user' => l.smConnectUser(a('address'), a('user')),
    'connect.no_password' => l.smConnectNoPassword(a('user')),
    'connect.rejected' => l.smConnectRejected(a('user')),
    'connect.root_key_rejected' => l.smConnectRootKeyRejected,
    'connect.root_password_rejected' => l.smConnectRootPasswordRejected,
    'root_access.not_needed' => l.smRootAccessNotNeeded,
    'root_access.done' => l.smRootAccessDone,
    'root_access.enabled' => l.smRootAccessEnabled(a('file')),
    'root_access.root_login_failed' => l.smRootAccessRootLoginFailed,
    'root_access.root_login_failed_reverted' => l.smRootAccessRootLoginFailedReverted,
    'root_access.no_sudo' => l.smRootAccessNoSudo,
    'root_access.sudo_password_needed' => l.smRootAccessSudoPasswordNeeded(a('user')),
    'root_access.sudo_password_wrong' => l.smRootAccessSudoPasswordWrong(a('user')),
    'root_access.sudo_denied' => l.smRootAccessSudoDenied(a('user'), a('detail')),
    'root_access.sudo_not_root' => l.smRootAccessSudoNotRoot,
    'root_access.permit_failed' => l.smRootAccessPermitFailed(a('before')),
    'os.done' => l.smOsDone(a('os'), a('arch')),
    'os.unsupported' => l.smOsUnsupported(a('os'), a('version')),
    'os.unsupported_arch' => l.smOsUnsupportedArch(a('arch')),
    'os.not_root' => l.smOsNotRoot,
    'os.port_in_use' => l.smOsPortInUse(a('port'), a('detail')),
    'existing.fresh' => l.smExistingFresh,
    'existing.found' => l.smExistingFound(a('node')),
    'existing.foreign_cluster' => l.smExistingForeignCluster,
    'existing.missing' => l.smExistingMissing,
    'existing.wrong_node' => l.smExistingWrongNode(a('node'), a('expected')),
    'packages.done' => l.smPackagesDone,
    'packages.no_upgrade' => l.smPackagesNoUpgrade,
    'auto_upgrades.not_started' => l.smAutoUpgradesNotStarted(a('error')),
    'bbr.done' => l.smBbrDone,
    'bbr.inactive' => l.smBbrInactive(a('now')),
    'ssh_key.done' => l.smSshKeyDone,
    'ssh_key.login_failed' => l.smSshKeyLoginFailed,
    'ssh_harden.done' => l.smSshHardenDone,
    'ssh_harden.key_login_failed' => l.smSshHardenKeyLoginFailed,
    'ssh_harden.reverted' => l.smSshHardenReverted,
    'firewall.done' => l.smFirewallDone(ports()),
    'firewall.done_ufw' => l.smFirewallDoneUfw(ports()),
    'firewall.done_ufw_failed' => l.smFirewallDoneUfwFailed(ports(), a('error')),
    'firewall.no_nftables' => l.smFirewallNoNftables(a('error')),
    'firewall.load_failed' => l.smFirewallLoadFailed(a('error')),
    'firewall.not_enabled' => l.smFirewallNotEnabled(a('unit'), a('error')),
    'firewall.rolled_back' => l.smFirewallRolledBack,
    'fail2ban.done' => l.smFail2banDone,
    'fail2ban.not_started' => l.smFail2banNotStarted(a('error')),
    'fail2ban.jail_inactive' => l.smFail2banJailInactive(a('error')),
    'xray.installed' => l.smXrayInstalled(a('version')),
    'xray.obtain' => l.smXrayObtain,
    'xray.uploading' => l.smXrayUploading(formatBytes(l, int.tryParse(a('bytes')) ?? 0)),
    'xray.done' => l.smXrayDone(formatBytes(l, int.tryParse(a('bytes')) ?? 0)),
    'xray.no_build' => l.smXrayNoBuild(a('arch')),
    'xray.unavailable' => l.smXrayUnavailable(a('version'), a('arch')),
    'xray.checksum' => l.smXrayChecksum(a('arch')),
    'agent.up_to_date' => l.smAgentUpToDate,
    'agent.done' => l.smAgentDone(a('sha256')),
    'agent.checksum' => l.smAgentChecksum,
    'agent.newer' => l.smAgentNewer(a('installed'), a('new')),
    'units.unchanged' => l.smUnitsUnchanged,
    'init.done' => l.smInitDone(a('node')),
    'init.foreign_cluster' => l.smInitForeignCluster,
    'records.done' => l.smRecordsDone(a('sent'), a('new')),
    'records.unreachable' => l.smRecordsUnreachable,
    'records.wrong_node' => l.smRecordsWrongNode(a('node'), a('expected')),
    'records.rejected' => l.smRecordsRejected,
    'self_check.done' => l.smSelfCheckDone(a('agent'), a('xray'), a('port')),
    'self_check.done_tls' => l.smSelfCheckDoneTls(a('agent'), a('xray'), a('port')),
    'self_check.tls_failed' => l.smSelfCheckTlsFailed(a('agent'), a('xray'), a('port'), a('error')),
    'self_check.unhealthy' => l.smSelfCheckUnhealthy,
    'self_check.not_listening' => l.smSelfCheckNotListening(a('port')),
    'reroot.already_done' => l.smRerootAlreadyDone,
    'reroot.resigned' => l.smRerootResigned(a('count')),
    'reroot.done' => l.smRerootDone,
    'peers.in_sync' => l.smPeersInSync(a('count')),
    'peers.none' => l.smPeersNone,
    'peers.waiting' => l.smPeersWaiting(pending()),
    'peers.timeout' => l.smPeersTimeout(pending()),
    'peers.unhealthy' => l.smPeersUnhealthy(a('error')),
    _ => null,
  };
}

/// The order of server.add steps, to show the plan before it runs.
const serverAddSteps = [
  'connect',
  'root-access',
  'os',
  'existing',
  'packages',
  'auto-upgrades',
  'bbr',
  'ssh-key',
  'ssh-harden',
  'firewall',
  'fail2ban',
  'xray',
  'agent',
  'units',
  'init',
  'start',
  'records',
  'self-check',
];

/// The order of a server's steps in server.upgrade (docs/CORE-API.md,
/// section 4).
const serverUpgradeSteps = [
  'connect',
  'os',
  'existing',
  'xray',
  'agent',
  'units',
  'start',
  'records',
  'self-check',
  'peers',
];

/// The order of a server's steps in cluster.recover (docs/CORE-API.md,
/// section 4): the login of every server first, then each moves.
const recoverSteps = ['connect', 'root-access', 'ssh-key', 'reroot'];

String clientStatusText(AppLocalizations l, String status) => switch (status) {
  'active' => l.statusActive,
  'paused' => l.statusPaused,
  'revoked' => l.statusRevoked,
  _ => status,
};

String serverStatusText(AppLocalizations l, String status) => switch (status) {
  'active' => l.serverActive,
  'retiring' => l.serverRetiring,
  'excluded' => l.serverExcluded,
  _ => l.serverMissingRecord,
};

/// The core's policy decision for a device (`block_reason`,
/// internal/policy), as a short note for the administrator.
String blockReasonText(AppLocalizations l, String reason) => switch (reason) {
  'client paused' => l.blockPaused,
  'client revoked' => l.blockRevoked,
  'quota exceeded' => l.blockQuota,
  'expired' => l.blockExpired,
  'over device limit' => l.blockDeviceLimit,
  'policy missing' || 'client missing' => l.blockSetup,
  _ => l.blockUnknown,
};
