// The admin devices (docs/ADMINS.md, section 8): the list with names,
// roles and fingerprints, waiting invitations, rename; adding a device on
// the main one (invitation, the answer, the confirmation with the
// fingerprint, the outcome); revoking with the plan of what stays; a
// co-owner becoming the main device; a helper; the lost role.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _root = '088fac5a9ab987f7';
const _other = '5c0ffee15bad1dea';
const _gone = '0ddba11cafe0babe';
const _me = 'feedface12345678';
const _request = 'kvn://r/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAh';

String _fp(String id) => '${id.substring(0, 4)} ${id.substring(4, 8)} ${id.substring(8, 12)} ${id.substring(12)}';

Map<String, Object?> _admin(String id, {bool root = false, bool revoked = false, bool self = false, bool ssh = false, String name = '', String platform = ''}) => {
  'id': id,
  'root': root,
  'revoked': revoked,
  'self': self,
  'ssh': root || ssh,
  'fingerprint': _fp(id),
  if (name.isNotEmpty) 'name': name,
  if (platform.isNotEmpty) 'platform': platform,
};

/// The app as the main device (or another admin device: [root] false,
/// [ssh] its server login) on the Administrators screen.
Future<(FakeTransport, FakePlatform, AppController)> _open(
  WidgetTester tester, {
  bool root = true,
  bool ssh = true,
  Map<String, FakeMethod> extra = const {},
  bool openAdmins = true,
}) async {
  var revoked = false;
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'server.status': (_) => {'servers': []},
    'cluster.state': (_) => {
      ...clusterJson(initialized: true, servers: 2),
      'root': root,
      'ssh': ssh,
      'admin_key': root ? _root : _me,
    },
    'admin.list': (_) => {
      'admins': [
        _admin(_root, root: true, self: root, name: 'Pixel', platform: 'android'),
        _admin(_gone, revoked: true, name: 'Old phone', platform: 'android'),
        _admin(_other, revoked: revoked, ssh: true, name: 'Mac', platform: 'macos'),
        if (!root) _admin(_me, self: true, ssh: ssh, name: 'Tablet', platform: 'android'),
      ],
    },
    'admin.pairings': (_) => {
      'pairings': [
        {
          'pairing_id': '1a2b3c4d',
          'expires_at': DateTime.now().add(const Duration(minutes: 40)).toUtc().toIso8601String(),
          'ssh': true,
          'name': 'Laptop',
        },
      ],
    },
    'admin.revoke': (r) {
      revoked = true;
      return {
        'key': r['key'],
        'discard': r['discard'],
        'records': ['client/c-1', 'device/d-1'],
        'kept': r['discard'] == true ? ['node/n1'] : ['client/c-1', 'device/d-1'],
        'dropped': r['discard'] == true ? ['client/c-1', 'device/d-1'] : [],
        'ssh': true,
        'ssh_removed': ['vps1'],
        'ssh_pending': ['vps2'],
      };
    },
    ...extra,
  });
  final p = FakePlatform();
  final c = AppController(core: KvnCore(t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  if (openAdmins) {
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    await _tapKey(tester, 'settings.admins');
    await tester.pumpAndSettle();
  }
  return (t, p, c);
}

Future<void> _tapKey(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
}

void main() {
  testWidgets('the list: names, platforms, roles, fingerprints, this device, revoked last', (tester) async {
    await _open(tester);
    expect(find.text('Pixel'), findsOneWidget);
    expect(find.text('Main device · Android'), findsOneWidget);
    expect(find.text('Co-owner · macOS'), findsOneWidget);
    expect(find.text(_fp(_other)), findsOneWidget);
    expect(find.text('This device'), findsOneWidget);
    expect(find.text('Revoked'), findsOneWidget);
    // Revocable: only the other live key; not the root, this device or a
    // revoked one.
    expect(find.byKey(const Key('admin.revoke.$_other')), findsOneWidget);
    expect(find.byKey(const Key('admin.revoke.$_root')), findsNothing);
    expect(find.byKey(const Key('admin.revoke.$_gone')), findsNothing);
    expect(
      tester.getTopLeft(find.byKey(const Key('admin.$_gone'))).dy,
      greaterThan(tester.getTopLeft(find.byKey(const Key('admin.$_other'))).dy),
    );
    // The main device adds; it has nothing to take over.
    expect(find.byKey(const Key('admins.add')), findsOneWidget);
    expect(find.byKey(const Key('admins.takeover')), findsNothing);
    expect(find.byKey(const Key('admins.leave')), findsNothing);
  });

  testWidgets('a waiting invitation is listed and cancelled', (tester) async {
    final (t, _, _) = await _open(tester, extra: {'admin.pair_cancel': (r) => {'pairing_id': r['pairing_id'], 'cancelled': true}});
    expect(find.byKey(const Key('pairing.1a2b3c4d')), findsOneWidget);
    expect(find.text('Laptop · Co-owner'), findsOneWidget);
    expect(find.textContaining('Valid until'), findsOneWidget);
    await _tapKey(tester, 'pairing.cancel.1a2b3c4d');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Cancel the invitation'));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.pair_cancel').single, {'pairing_id': '1a2b3c4d'});
  });

  testWidgets('rename', (tester) async {
    final (t, _, _) = await _open(tester, extra: {'admin.rename': (r) => _admin(_other, name: r['name'] as String)});
    await _tapKey(tester, 'admin.rename.$_other');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('admin.renameField')), 'Mac mini');
    await tester.tap(find.byKey(const Key('admin.renameSave')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.rename').single, {'key': _other, 'name': 'Mac mini'});
    expect(find.text('Name saved'), findsOneWidget);
  });

  group('adding a device on the main one', () {
    Map<String, FakeMethod> pairing({bool valid = true, String error = ''}) => {
      'admin.pair': (r) => {
        'pairing_id': '9f8e7d6c',
        'link': 'kvn://a/SECRETPAIRINGLINK',
        'expires_at': DateTime.now().add(const Duration(hours: 1)).toUtc().toIso8601String(),
        'ssh': r['ssh'],
        'nodes': ['vps1'],
      },
      'admin.inspect_request': (r) => {
        'name': 'Mac',
        'platform': 'macos',
        'key_id': 'a1b2c3d4e5f60718',
        'fingerprint': 'a1b2 c3d4 e5f6 0718',
        'ssh': true,
        'pairing_id': '9f8e7d6c',
        'valid': valid,
        'error': error,
        'message': error.isEmpty ? '' : 'pairing already used',
      },
    };

    testWidgets('co-owner by default: invitation, answer, fingerprint, confirmation, outcome', (tester) async {
      final (t, p, _) = await _open(
        tester,
        extra: {
          ...pairing(),
          'admin.grant': (r) => {
            'key': 'a1b2c3d4e5f60718',
            'fingerprint': 'a1b2 c3d4 e5f6 0718',
            'name': 'Mac',
            'platform': 'macos',
            'ssh': true,
            'ssh_servers': [
              {'server': 'vps1', 'ok': true, 'error': ''},
              {'server': 'vps2', 'ok': false, 'error': 'dial tcp: timeout'},
            ],
          },
        },
      );
      await _tapKey(tester, 'admins.add');
      await tester.pumpAndSettle();
      expect(find.text('Co-owner'), findsOneWidget);
      expect(find.text('Helper'), findsOneWidget);
      await _tapKey(tester, 'pair.create');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.pair').single, {'ssh': true, 'ttl_sec': 3600});
      expect(find.byKey(const Key('pair.qr')), findsOneWidget);
      expect(find.textContaining('one-time, valid until'), findsOneWidget);
      await _tapKey(tester, 'pair.share');
      await tester.pumpAndSettle();
      expect(p.shared.single, contains('kvn://a/SECRETPAIRINGLINK'));

      await _tapKey(tester, 'pair.next');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('answer.link')), 'here: $_request');
      await _tapKey(tester, 'answer.continue');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.inspect_request').single, {'request': _request});
      expect(find.text('“Mac”, macOS'), findsOneWidget);
      expect(find.text('a1b2 c3d4 e5f6 0718'), findsOneWidget);
      expect(find.textContaining('log in to the servers as root'), findsOneWidget);

      // No grant before the comparison is confirmed.
      final grant = find.byKey(const Key('grant.confirm'));
      await tester.ensureVisible(grant);
      expect(tester.widget<ButtonStyleButton>(grant).onPressed, isNull);
      await _tapKey(tester, 'grant.compared');
      await tester.pump();
      expect(tester.widget<ButtonStyleButton>(grant).onPressed, isNotNull);
      await _tapKey(tester, 'grant.confirm');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.grant').single, {'request': _request});
      expect(find.byKey(const Key('grant.done')), findsOneWidget);
      expect(find.text('Access given to “Mac”'), findsOneWidget);
      expect(find.text('Server login: vps1'), findsOneWidget);
      expect(find.byKey(const Key('grant.sshPending')), findsOneWidget);
      expect(find.textContaining('vps2'), findsOneWidget);
    });

    testWidgets('helper: no server login offered', (tester) async {
      final (t, _, _) = await _open(tester, extra: pairing());
      await _tapKey(tester, 'admins.add');
      await tester.pumpAndSettle();
      await _tapKey(tester, 'pair.helper');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('pair.name')), 'Anna’s phone');
      await _tapKey(tester, 'pair.create');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.pair').single, {'name': 'Anna’s phone', 'ssh': false, 'ttl_sec': 3600});
    });

    testWidgets('a used invitation is said plainly and cannot be granted', (tester) async {
      final (t, _, _) = await _open(tester, extra: pairing(valid: false, error: 'pairing_used'));
      await _tapKey(tester, 'admins.answer');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('answer.link')), _request);
      await _tapKey(tester, 'answer.continue');
      await tester.pumpAndSettle();
      expect(find.text('This invitation was already used. Make a new one on the main device.'), findsOneWidget);
      expect(find.byKey(const Key('grant.confirm')), findsNothing);
      expect(t.requestsOf('admin.grant'), isEmpty);
    });

    testWidgets('an answer opened by the system goes to the confirmation', (tester) async {
      final (t, p, _) = await _open(tester, extra: pairing(), openAdmins: false);
      p.openLink(_request);
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.inspect_request').single, {'request': _request});
      expect(find.text('a1b2 c3d4 e5f6 0718'), findsOneWidget);
    });

    testWidgets('a device invite is not taken for an answer', (tester) async {
      await _open(tester);
      await _tapKey(tester, 'admins.answer');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('answer.link')), testInvite);
      await _tapKey(tester, 'answer.continue');
      await tester.pumpAndSettle();
      expect(find.textContaining('It starts with kvn://r/'), findsOneWidget);
    });
  });

  group('revoke', () {
    testWidgets('without "wrong hands": everything is taken over', (tester) async {
      final (t, _, _) = await _open(tester);
      await _tapKey(tester, 'admin.revoke.$_other');
      await tester.pumpAndSettle();
      expect(find.text('Revoke “Mac”'), findsOneWidget);
      expect(find.textContaining('this device takes it over'), findsOneWidget);
      await _tapKey(tester, 'revoke.confirm');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.revoke').single, {'key': _other, 'discard': false});
      expect(t.requestsOf('admin.revoke_plan'), isEmpty);
      expect(find.text('“Mac” is revoked'), findsOneWidget);
      expect(find.text('Taken over by this device: 2.'), findsOneWidget);
      // A co-owner: the login key is still on a server it did not reach.
      expect(find.byKey(const Key('revoke.sshPending')), findsOneWidget);
      expect(find.textContaining('vps2'), findsOneWidget);
      await _tapKey(tester, 'revoke.close');
      await tester.pumpAndSettle();
      expect(find.text('Revoked'), findsNWidgets(2));
    });

    testWidgets('wrong hands: the plan by group, items kept together with what they need', (tester) async {
      final (t, _, _) = await _open(
        tester,
        extra: {
          'admin.revoke_plan': (r) => {
            'key': _other,
            'name': 'Mac',
            'fingerprint': _fp(_other),
            'discard': true,
            'ssh': true,
            'items': [
              {'ref': 'node/n1', 'group': 'servers', 'kind': 'node', 'id': 'n1', 'name': 'vps3', 'keep': true, 'choice': true},
              {'ref': 'client/c-1', 'group': 'people', 'kind': 'client', 'id': 'c-1', 'name': 'bob', 'keep': false, 'choice': true},
              {
                'ref': 'device/d-1',
                'group': 'devices',
                'kind': 'device',
                'id': 'd-1',
                'name': 'phone',
                'client': 'bob',
                'keep': false,
                'choice': true,
                'needs': ['client/c-1'],
              },
              {'ref': 'cluster/x', 'group': 'service', 'kind': 'cluster', 'id': 'x', 'keep': true, 'choice': false},
            ],
          },
        },
      );
      await _tapKey(tester, 'admin.revoke.$_other');
      await tester.pumpAndSettle();
      await _tapKey(tester, 'revoke.discard');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.revoke_plan').single, {'key': _other, 'discard': true});
      expect(find.textContaining('a server added by a stranger'), findsOneWidget);
      expect(find.textContaining('People it only changed disappear too'), findsOneWidget);
      expect(find.text('phone of bob'), findsOneWidget);
      expect(find.text('The network’s service settings always stay.'), findsOneWidget);

      bool kept(String ref) => tester.widget<SwitchListTile>(find.byKey(Key('revoke.item.$ref'))).value;
      expect(kept('node/n1'), isTrue);
      expect(kept('client/c-1'), isFalse);
      // Keeping the device keeps its person.
      await _tapKey(tester, 'revoke.item.device/d-1');
      await tester.pumpAndSettle();
      expect(kept('device/d-1'), isTrue);
      expect(kept('client/c-1'), isTrue);
      // Dropping the person drops the device.
      await _tapKey(tester, 'revoke.item.client/c-1');
      await tester.pumpAndSettle();
      expect(kept('client/c-1'), isFalse);
      expect(kept('device/d-1'), isFalse);
      // The server is dropped too.
      await _tapKey(tester, 'revoke.item.node/n1');
      await tester.pumpAndSettle();
      await _tapKey(tester, 'revoke.item.client/c-1');
      await tester.pumpAndSettle();

      await _tapKey(tester, 'revoke.confirm');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.revoke').single, {
        'key': _other,
        'discard': true,
        'keep': ['client/c-1'],
      });
      expect(find.text('Kept: 1; removed from the servers: 2.'), findsOneWidget);
      expect(find.textContaining('Give the family’s apps new invitations'), findsOneWidget);
    });

    testWidgets('a refused revocation is said plainly and changes nothing', (tester) async {
      final (t, _, _) = await _open(
        tester,
        extra: {'admin.revoke': (_) => throw FakeError('already_revoked', 'admin key is already revoked')},
      );
      await _tapKey(tester, 'admin.revoke.$_other');
      await tester.pumpAndSettle();
      await _tapKey(tester, 'revoke.confirm');
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.revoke'), hasLength(1));
      expect(find.text('This key is already revoked.'), findsOneWidget);
      expect(find.byKey(const Key('revoke.done')), findsNothing);
    });
  });

  group('another admin device', () {
    testWidgets('a co-owner sees the keys, cannot revoke, may become the main device', (tester) async {
      late FakeTransport transport;
      final (t, _, c) = await _open(
        tester,
        root: false,
        extra: {
          'cluster.takeover': (r) => {'operation_id': r['operation_id']},
          'operation.cancel': (r) => {'operation_id': r['operation_id'], 'cancelling': true},
        },
      );
      transport = t;
      expect(find.byKey(const Key('admin.revoke.$_other')), findsNothing);
      expect(find.byKey(const Key('admin.rename.$_other')), findsNothing);
      expect(find.byKey(const Key('admins.add')), findsNothing);
      expect(find.text('Tablet'), findsOneWidget);
      expect(find.text('Co-owner · Android'), findsOneWidget);

      await _tapKey(tester, 'admins.takeover');
      await tester.pumpAndSettle();
      expect(find.textContaining('If it simply broke, you need not do anything'), findsOneWidget);
      expect(find.textContaining('The family’s apps move to the new key by themselves.'), findsOneWidget);
      expect(find.textContaining('add them again afterwards'), findsOneWidget);
      await _tapKey(tester, 'takeover.start');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Become the main device').last);
      await tester.pump();
      await tester.pump();
      final id = t.requestsOf('cluster.takeover').single['operation_id'] as String;
      void step(String server, String step, String status) => transport.emit('operation.progress', {
        'operation_id': id,
        'step': {'step': step, 'title': step, 'status': status, 'message': '', 'server': server},
      });
      step('vps1', 'connect', 'done');
      step('vps1', 'reroot', 'done');
      step('vps3', 'connect', 'failed');
      await tester.pump(const Duration(milliseconds: 100));
      expect(find.text('Moving the servers to the new key…'), findsOneWidget);
      expect(find.byKey(const Key('takeover.server.vps1')), findsOneWidget);

      // The app is the main device of the new network now.
      transport.methods['cluster.state'] = (_) => {
        ...clusterJson(initialized: true, servers: 2),
        'id': '7777aaaabbbbcccc',
        'root': true,
        'ssh': true,
      };
      transport.emit('operation.done', {
        'operation_id': id,
        'method': 'cluster.takeover',
        'result': {
          'cluster_id': '7777aaaabbbbcccc',
          'old_cluster_id': '088fac5a9ab987f7',
          'servers': [
            {'name': 'vps1', 'host': '203.0.113.5'},
          ],
          'failed': [
            {'name': 'vps3', 'host': '198.51.100.7', 'code': 'ssh_auth_failed', 'error': 'ssh: unable to authenticate'},
          ],
          'others': ['vps3'],
        },
      });
      await tester.pumpAndSettle();
      expect(find.text('This device is the main one now'), findsOneWidget);
      expect(find.text('Moved: vps1'), findsOneWidget);
      expect(find.text('Network ID 7777 aaaa bbbb cccc'), findsOneWidget);
      expect(find.byKey(const Key('takeover.notMoved')), findsOneWidget);
      expect(c.cluster!.root, isTrue);
    });

    testWidgets('a helper is told what a lost main device means and may forget the role', (tester) async {
      final (t, _, c) = await _open(
        tester,
        root: false,
        ssh: false,
        extra: {'admin.leave': (_) => {'aside': 'admin.previous-20261217T101500Z'}},
      );
      expect(find.text('Helper · Android'), findsOneWidget);
      expect(find.byKey(const Key('admins.helperNote')), findsOneWidget);
      expect(find.byKey(const Key('admins.takeover')), findsNothing);
      t.methods['cluster.state'] = (_) => clusterJson();
      await _tapKey(tester, 'admins.leave');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Forget the administrator role').last);
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.leave').single, isEmpty);
      expect(c.isAdmin, isFalse);
      expect(find.byKey(const Key('welcome.invite')), findsOneWidget);
    });

    testWidgets('a helper sees why servers cannot be set up here', (tester) async {
      await _open(
        tester,
        root: false,
        ssh: false,
        openAdmins: false,
        extra: {
          'server.list': (_) => {
            'servers': [
              {'name': 'vps1', 'node_id': 'n1', 'status': 'active', 'address': '203.0.113.5', 'vless_port': 443, 'managed': false},
            ],
          },
        },
      );
      await tester.tap(find.text('Servers'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('servers.helperNote')), findsOneWidget);
      expect(find.byKey(const Key('servers.add')), findsNothing);
      expect(find.byKey(const Key('servers.upgradeAll')), findsNothing);
      // The network's name under the title.
      expect(find.text('Network “Family”'), findsOneWidget);
    });
  });

  group('lost role and overwrites', () {
    testWidgets('servers refuse the key: the role can be forgotten', (tester) async {
      final (t, _, c) = await _open(
        tester,
        root: false,
        openAdmins: false,
        extra: {
          'client.list': (_) => throw FakeError('admin_key_refused', 'every server refused the admin key'),
          'admin.leave': (_) => {'aside': 'admin.previous-20261217T101500Z'},
        },
      );
      await tester.pumpAndSettle();
      expect(c.adminAccessLost, isTrue);
      expect(find.byKey(const Key('lostAccess')), findsOneWidget);
      expect(find.text('This device no longer manages the network'), findsOneWidget);
      t.methods['cluster.state'] = (_) => clusterJson();
      await _tapKey(tester, 'lostAccess.leave');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Forget the administrator role').last);
      await tester.pumpAndSettle();
      expect(t.requestsOf('admin.leave'), hasLength(1));
      expect(find.byKey(const Key('welcome.invite')), findsOneWidget);
    });

    testWidgets('no server answers a device that is not the main one: a softer offer', (tester) async {
      await _open(
        tester,
        root: false,
        openAdmins: false,
        extra: {
          'server.list': (_) => {
            'servers': [
              {'name': 'vps1', 'node_id': 'n1', 'status': 'active', 'address': '203.0.113.5', 'vless_port': 443, 'managed': false},
            ],
          },
          'server.status': (_) => {
            'servers': [
              {'name': 'vps1', 'problem': 'unreachable'},
            ],
          },
        },
      );
      await tester.tap(find.text('Servers'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('lostAccess.maybe')), findsOneWidget);
    });

    testWidgets('a change another admin replaced is a quiet line on People', (tester) async {
      final (t, _, _) = await _open(tester, openAdmins: false);
      t.emit('record.overwritten', {
        'kind': 'client',
        'id': 'c-1',
        'name': 'alice',
        'deleted': false,
        'by': _other,
        'by_name': 'Mac',
      });
      await tester.pumpAndSettle();
      expect(find.text('Person alice was changed by “Mac” after your change'), findsOneWidget);
    });
  });
}
