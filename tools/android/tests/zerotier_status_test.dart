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
  final home = await Directory.systemTemp.createTemp('flclashzt-status-');
  try {
    final output = utf8.decode(
      await ZeroTierStatus.exportDiagnostics(home.path, 42, status),
    );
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
    check(await ZeroTierStatus.read(home.path) == null, 'no node');
    final dir = await Directory('${home.path}/embedded-zerotier').create();
    final incident = File('${dir.path}/direct-health.json');
    final now = DateTime.now().millisecondsSinceEpoch;
    final journal = File('${dir.path}/path-history.json');
    await journal.writeAsString(
      jsonEncode([
        {
          'timestampMs': now - 70,
          'event': 'path_retired',
          'trace': 7,
          'path': 'DIRECT',
          'peerActivity': true,
          'address': marker,
        },
        {
          'timestampMs': now - 60,
          'event': 'target_traffic',
          'trace': 7,
          'path': marker,
        },
        for (final event in [
          'peer_unmapped',
          'neighbor_hint',
          'neighbor_confirmed',
          'neighbor_missing',
          'neighbor_noncanonical',
          'sdk_peer_missing',
          'target_heard',
        ])
          {'timestampMs': now - 50, 'event': event, 'trace': 7, 'mac': marker},
        {
          'timestampMs': now - 20,
          'event': 'hint_state',
          'trace': 7,
          'hint': {
            'attempt': 2,
            'identityReady': true,
            'upstreamPath': false,
            'route': 'RELAY',
            'tx': 'submitted',
            'firstPeerRx': 'DIRECT',
            'token': marker,
            'address': marker,
          },
        },
        {
          'timestampMs': now - 12,
          'event': 'wire',
          'trace': 7,
          'path': 'RELAY',
          'wire': {
            'kind': 'solicitation',
            'result': 'submitted',
            'family': 6,
            'slot': 1,
            'tag': '0123456789ab',
            'peer': marker,
            'packet': marker,
          },
        },
        {
          'timestampMs': now - 11,
          'event': 'wire',
          'trace': 7,
          'wire': {
            'kind': 'control',
            'result': 'received',
            'family': 4,
            'tag': marker,
            'slot': 400,
            'address': marker,
          },
        },
        {
          'timestampMs': now - 10,
          'event': 'public_verified',
          'trace': 7,
          'probe': {
            'source': 'direct',
            'family': 6,
            'result': 'verified',
            'generation': 3,
            'offer': 'same',
            'history': 'different',
            'ip': marker,
          },
        },
        {
          'timestampMs': now - 10,
          'event': 'public_skipped',
          'trace': 7,
          'probe': {
            'source': 'history',
            'family': 4,
            'result': 'lookup',
            'generation': marker,
            'offer': marker,
            'history': marker,
          },
        },
        {
          'timestampMs': now - 10,
          'event': 'neighbor_hint',
          'trace': 7,
          'hint': {
            'attempt': 3,
            'identityReady': marker,
            'route': marker,
            'tx': marker,
            'firstPeerRx': marker,
          },
        },
        {'timestampMs': now - 86400000, 'event': 'node_started'},
        {'timestampMs': now, 'event': marker},
      ]),
    );
    for (final current in [null, status]) {
      final payload = utf8.decode(
        await ZeroTierStatus.exportDiagnostics(home.path, 42, current),
      );
      final paths = jsonDecode(payload)['pathEvents'];
      check(
        paths.length == 15 &&
            paths[12]['probe']['offer'] == 'same' &&
            paths[12]['probe']['generation'] == 3 &&
            paths[12]['probe']['history'] == 'different' &&
            paths[13]['probe'].length == 3 &&
            paths[10]['wire']['slot'] == 1 &&
            paths[10]['wire']['tag'] == '0123456789ab' &&
            paths[11]['wire'].length == 3 &&
            paths[9]['hint']['route'] == 'RELAY' &&
            paths[9]['hint']['tx'] == 'submitted' &&
            paths[9]['hint']['firstPeerRx'] == 'DIRECT' &&
            paths[9]['hint']['upstreamPath'] == false &&
            paths.last['hint'].length == 1 &&
            paths.first['trace'] == paths.last['trace'] &&
            paths.first['path'] == 'DIRECT' &&
            paths.first['peerActivity'] &&
            !payload.contains(marker) &&
            !payload.contains('timestampMs'),
        'recovery journal',
      );
    }
    await journal.writeAsString('broken');
    await incident.writeAsString(
      jsonEncode([
        {
          'timestampMs': now - 20,
          'event': 'physical DNS wait expired',
          'count': 3,
          'host': marker,
          'dial': {
            'protocol': 'TCP',
            'code': 'timeout',
            'addressBits': 0,
            'source': 'resolved',
            'elapsedMs': 22,
            'linkAgeMs': -1,
            'uid': marker,
          },
        },
        {
          'timestampMs': now,
          'event': 'UDP UID unknown recovered',
          'count': 1,
          'dial': {'code': marker},
          'owner': {
            'reason': 'permission',
            'route': 'normal',
            'hadFlow': true,
            'queueMs': 52,
            'retries': 2,
            'tuples': 3,
            'trace': {'flowId': 94, 'generation': 2, 'uid': marker},
            'uid': marker,
          },
        },
        {'timestampMs': now, 'event': marker, 'count': 2},
        {
          'timestampMs': now,
          'event': 'physical DNS attempt',
          'count': 1,
          'dns': {
            'attempt': 2,
            'result': 'success',
            'late': true,
            'nativeMs': 85,
            'joins': 4,
            'queueMs': 0,
            'domain': marker,
          },
        },
        {
          'timestampMs': now,
          'event': 'TCP candidate',
          'count': 1,
          'dial': {
            'protocol': 'TCP',
            'source': 'resolved',
            'code': 'success',
            'addressBits': 32,
            'elapsedMs': 200,
            'host': marker,
          },
          'owner': {'reason': marker, 'route': 'normal', 'hadFlow': true},
        },
        {
          'timestampMs': now,
          'event': 'UDP reply timeout',
          'count': 1,
          'udp': {
            'flowId': 94,
            'generation': 2,
            'sendAgeMs': 60000,
            'replyAgeMs': -1,
            'sent': 5,
            'received': 0,
            'pending': 0,
            'ip': marker,
          },
        },
        {
          'timestampMs': now,
          'event': 'TCP fake mapping missing',
          'udp': {'flowId': marker, 'generation': 2},
          'count': 6,
          'owners': 1,
          'targets': 2,
          'uid': marker,
          'pool': {
            'Opens': 2,
            'Evictions': 1,
            'StorageErrors': marker,
            'other': marker,
          },
        },
      ]),
    );
    final offline = utf8.decode(
      await ZeroTierStatus.exportDiagnostics(home.path, 42, null),
    );
    final events = jsonDecode(offline)['directEvents'];
    check(
      events.length == 6 &&
          events[4]['udp']['flowId'] == events[1]['owner']['trace']['flowId'] &&
          events[4]['udp']['generation'] == 2 &&
          events[4]['udp']['sendAgeMs'] == 60000 &&
          events[4]['udp'].length == 6 &&
          !events.last.containsKey('udp') &&
          events[1]['owner'].length == 7 &&
          events[1]['owner']['tuples'] == 3 &&
          events[3]['dial']['code'] == 'success' &&
          !events[3].containsKey('owner') &&
          events[2]['dns']['joins'] == 4 &&
          events[2]['dns']['late'] == true &&
          events[2]['dns'].length == 6 &&
          events.first['dial']['elapsedMs'] == 22 &&
          events.first['dial'].length == 5 &&
          !events[1].containsKey('dial') &&
          events.last['owners'] == 1 &&
          events.last['targets'] == 2 &&
          events.last['pool']['Evictions'] == 1 &&
          events.last['pool'].length == 2 &&
          events.first['count'] == 3 &&
          events.first['ageMs'] >= 20 &&
          !offline.contains(marker) &&
          !offline.contains('timestampMs'),
      'offline redaction',
    );
    await incident.writeAsString(
      jsonEncode([
        for (final event in [
          'service scheduling gap',
          'core scheduling gap',
          'UDP DNS relay degraded',
        ])
          {
            'event': event,
            'timestampMs': DateTime.now().millisecondsSinceEpoch,
            'count': 1,
            'pause': {
              'awakeMs': 32312,
              'sleepMs': 0,
              'dnsStarted': 2,
              'dnsWritten': 1,
              'expiredQueries': -1,
              'tunArrivals': marker,
              'domain': marker,
            },
          },
      ]),
    );
    final gaps = jsonDecode(
      utf8.decode(await ZeroTierStatus.exportDiagnostics(home.path, 42, null)),
    )['directEvents'];
    check(
      gaps.length == 3 &&
          gaps.first['pause'].length == 4 &&
          gaps.last['pause']['awakeMs'] == 32312 &&
          !jsonEncode(gaps).contains(marker),
      'pause redaction',
    );
    await incident.writeAsString('invalid');
    check(
      jsonDecode(
        utf8.decode(
          await ZeroTierStatus.exportDiagnostics(home.path, 42, status),
        ),
      )['directEvents'].isEmpty,
      'broken history',
    );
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
