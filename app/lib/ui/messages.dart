import '../core/kvn_core.dart';
import '../l10n/app_localizations.dart';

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
    ErrorCode.foreignCluster => l.errForeignCluster,
    ErrorCode.sshAuthFailed => l.errSshAuthFailed,
    ErrorCode.noSudo => l.errNoSudo,
    ErrorCode.hostKeyMismatch => l.errHostKeyMismatch,
    ErrorCode.agentBinaryMissing => l.errAgentBinaryMissing,
    ErrorCode.xrayUnavailable => l.errXrayUnavailable,
    ErrorCode.notEnrolled => l.errNotEnrolled,
    ErrorCode.alreadyEnrolled => l.errAlreadyEnrolled,
    ErrorCode.inviteInvalid => l.errInviteInvalid,
    ErrorCode.inviteExpired => l.errInviteExpired,
    ErrorCode.inviteUsed => l.errInviteUsed,
    ErrorCode.rateLimited => l.errRateLimited,
    ErrorCode.nodeRefused => l.errNodeRefused,
    ErrorCode.vpnRunning => l.errVpnRunning,
    ErrorCode.vpnStartFailed => l.errVpnStartFailed,
    ErrorCode.vpnPermissionDenied => l.errVpnPermissionDenied,
    ErrorCode.vpnEstablishFailed => l.errVpnEstablishFailed,
    ErrorCode.vpnUnavailable => l.errVpnUnavailable,
    ErrorCode.accessDenied => l.errAccessDenied,
    ErrorCode.closed => l.errClosed,
    _ => l.errFailed,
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
  _ => fallback.isNotEmpty ? fallback : step,
};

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
