import 'dart:convert';
import 'dart:io';

import '../zerotier_status.dart';

void check(bool ok, String message) {
  if (!ok) throw StateError(message);
}

Future<void> main() async {
  const stamp = 1234567891234;
  const marker = 'private.example';
  final raw = jsonEncode({
    'timestampMs': stamp,
    'nodeId': '0123456789',
    'online': true,
    'networks': [
      {
        'id': '123456789abcdef0',
        'name': marker,
        'status': 'OK',
        'addresses': ['192.0.2.7', '2001:db8::1'],
        'routes': ['192.0.2.0/24', '2001:db8::/64'],
      },
      {'id': '123456789abcdef1', 'status': 'ACCESS_DENIED'},
      {'id': '123456789abcdef2', 'status': marker},
    ],
    'peerCount': 300,
    'peers': [
      {'id': 'aabbccddee', 'role': 'PLANET', 'path': 'DIRECT', 'latencyMs': 17},
      {
        'id': '1122334455',
        'role': 'LEAF',
        'path': 'RELAY',
        'latencyMs': -1,
        'addresses': ['198.51.100.9', 'fd12::5'],
        'lastKnownAddresses': ['203.0.113.8'],
      },
      {'id': '6666666666', 'role': marker, 'path': marker},
    ],
    'events': [
      {'timestampMs': stamp - 400, 'event': 'reader_failed', 'details': marker},
      {'timestampMs': stamp - 200, 'event': marker},
    ],
  });
  final status = ZeroTierStatus.decode(raw, stamp + 3000)!;
  check(
    status.networks.values.first.name == marker && status.online,
    'network status',
  );
  check(
    status.peers.first.path == 'RELAY' && status.peerCount == 300,
    'peer order/count',
  );
  check(
    ZeroTierStatus.decode(raw, stamp + 4001) == null &&
        ZeroTierStatus.decode(raw, stamp - 1) == null,
    'freshness',
  );
  final output = utf8.decode(status.diagnostics(42));
  check(
    status.peers.first.addresses.join(',') == '198.51.100.9,fd12::5' &&
        status.peers.first.lastKnownAddresses.single == '203.0.113.8' &&
        status.peers[1].lastKnownAddresses.isEmpty &&
        status.peers[1].addresses.isEmpty,
    'peer virtual addresses and legacy snapshots',
  );
  for (final sensitive in [
    '198.51.100.9',
    'fd12::5',
    '203.0.113.8',
    marker,
    '123456789',
    '0123456789',
    '192.0.2',
    '2001:db8',
    '1122334455',
    'aabbccddee',
    '6666666666',
  ]) {
    check(!output.contains(sensitive), 'sensitive diagnostic data');
  }
  final report = jsonDecode(output);
  check(
    report['networks'][0]['addressesV6'] == 1 &&
        report['networks'][0]['routes'] == 2 &&
        report['networks'][1]['status'] == 'ACCESS_DENIED',
    'network summary',
  );
  check(
    report['events'].length == 1 && report['events'][0]['ageMs'] == 400,
    'sanitized event',
  );
  check(
    report['peers'][1]['latencyMs'] == 17 &&
        report['peers'][2]['path'] == 'UNKNOWN',
    'path summary',
  );
  final home = await Directory.systemTemp.createTemp('flclashzt-status-');
  try {
    check(await ZeroTierStatus.read(home.path) == null, 'no node');
    final dir = await Directory('${home.path}/embedded-zerotier').create();
    check(await ZeroTierStatus.read(home.path) == null, 'no snapshot');
    check(await File('${dir.path}/status.request').exists(), 'request');
    await File('${dir.path}/status.json').writeAsString(
      raw.replaceAll('$stamp', '${DateTime.now().millisecondsSinceEpoch}'),
    );
    check(
      (await ZeroTierStatus.read(home.path))?.peers.length == 3,
      'active reader',
    );
  } finally {
    await home.delete(recursive: true);
  }
}
