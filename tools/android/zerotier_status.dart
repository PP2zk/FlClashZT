import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

typedef NetworkState = ({
  String name,
  String status,
  List<String> addresses,
  List<String> routes,
});
typedef PeerState = ({
  String id,
  String role,
  String path,
  int latencyMs,
  List<String> addresses,
  List<String> lastKnownAddresses,
});

const _networkStates = {
  'REQUESTING_CONFIGURATION',
  'OK',
  'ACCESS_DENIED',
  'NOT_FOUND',
  'PORT_ERROR',
  'CLIENT_TOO_OLD',
  'AUTHENTICATION_REQUIRED',
};
const _events = {
  'node_started',
  'network_config_changed',
  'reader_failed',
  'binding_failed',
  'socket_open_failed',
  'node_start_failed',
  'demand_stalled',
  'underlay_changed',
  'node_reopened',
};

class ZeroTierStatus {
  final int timestamp;
  final int peerCount;
  final String nodeId;
  final bool online;
  final Map<String, NetworkState> networks;
  final List<PeerState> peers;
  final List<({int timestamp, String event})> events;

  ZeroTierStatus._(
    this.timestamp,
    this.peerCount,
    this.nodeId,
    this.online,
    this.networks,
    this.peers,
    this.events,
  );

  static ZeroTierStatus? decode(String source, int now) {
    final data = jsonDecode(source) as Map<String, dynamic>;
    final stamp = data['timestampMs'] as int;
    if (stamp > now || now - stamp > 4000) return null;
    final networks = <String, NetworkState>{};
    for (final net in data['networks'] as List? ?? const []) {
      networks[net['id'] as String] = (
        name: net['name'] as String? ?? '',
        status: _networkStates.contains(net['status'])
            ? net['status'] as String
            : 'UNKNOWN',
        addresses: List<String>.from(net['addresses'] ?? const []),
        routes: List<String>.from(net['routes'] ?? const []),
      );
    }
    final peers = <PeerState>[];
    for (final p in data['peers'] as List? ?? const []) {
      peers.add((
        id: p['id'] as String,
        addresses: List<String>.from(p['addresses'] ?? const []),
        lastKnownAddresses: List<String>.from(
          p['lastKnownAddresses'] ?? const [],
        ),
        role: const {'LEAF', 'MOON', 'PLANET'}.contains(p['role'])
            ? p['role'] as String
            : 'UNKNOWN',
        path: const {'DIRECT', 'RELAY'}.contains(p['path'])
            ? p['path'] as String
            : 'UNKNOWN',
        latencyMs: p['latencyMs'] as int? ?? -1,
      ));
    }
    peers.sort(
      (a, b) =>
          a.role != b.role ? a.role.compareTo(b.role) : a.id.compareTo(b.id),
    );
    return ZeroTierStatus._(
      stamp,
      data['peerCount'] as int? ?? peers.length,
      data['nodeId'] as String,
      data['online'] as bool,
      networks,
      peers,
      [
        for (final e in data['events'] as List? ?? const [])
          if (_events.contains(e['event']) &&
              e['timestampMs'] is int &&
              e['timestampMs'] <= stamp)
            (timestamp: e['timestampMs'] as int, event: e['event'] as String),
      ],
    );
  }

  // The core owns the directory and writes the snapshot by atomic rename.
  static Future<ZeroTierStatus?> read(String home) async {
    final dir = Directory('$home/embedded-zerotier');
    if (!await dir.exists()) return null;
    await File('${dir.path}/status.request').writeAsString('1');
    final file = File('${dir.path}/status.json');
    if (!await file.exists()) return null;
    final text = await file.readAsString();
    return decode(text, DateTime.now().millisecondsSinceEpoch);
  }

  // Direct routing works even without a running ZeroTier node. Read the
  // bounded incident history only on an explicit export, including offline.
  static Future<Uint8List> exportDiagnostics(
    String home,
    int build,
    ZeroTierStatus? live,
  ) async {
    final report =
        live?._report(build) ?? <String, dynamic>{'schema': 1, 'build': build};
    final now = DateTime.now().millisecondsSinceEpoch;
    final events = <Map<String, dynamic>>[];
    Map<String, int>? trace(dynamic value) {
      if (value is! Map) return null;
      final id = value['flowId'];
      final generation = value['generation'];
      if (id is! int ||
          id < 1 ||
          id > (1 << 52) ||
          generation is! int ||
          generation < 0)
        return null;
      return {'flowId': id, 'generation': generation};
    }

    final allowed = {
      'UDP DNS relay degraded',
      'core scheduling gap',
      'service scheduling gap',
      'network selected',
      'network grace',
      'grace ended',
      'no network',
      'addresses changed',
      'owner unknown',
      'TCP handover retry',
      'IPv6 capability changed',
      'UDP classification delayed',
      'UDP ownership conflict',
      'TCP candidate',
      'UDP unverified flow cancelled',
      'UDP owner or policy changed',
      for (final protocol in ['TCP', 'UDP']) ...[
        '$protocol same owner success',
        '$protocol owner changed during lookup',
        for (final kind in ['UID', 'package']) ...[
          '$protocol $kind unknown',
          '$protocol $kind unknown recovered',
        ],
      ],
      'invalid TCP mapping',
      'invalid UDP mapping',
      'fake pool changed',
      'TCP invalid destination',
      'UDP invalid destination',
      'TCP fake mapping missing',
      'UDP fake mapping missing',
      'TCP fake host malformed',
      'UDP fake host malformed',
      'TCP fake host literal',
      'UDP fake host literal',
      'direct TCP dial failed',
      'direct UDP dial failed',
      'UDP reply timeout',
      'UDP idle expired',
      'UDP direct reopened',
      'UDP direct admitted',
      'UDP reply forwarded',
      'UDP send expired',
      'UDP normal handoff',
      'UDP target changed',
      'UDP socket closed',
      'UDP state reset',
      'UDP read failed',
      'direct UDP write failed',
      'UDP classification queue full',
      'UDP flow queue full',
      'UDP session changed or full',
      'UDP reply failed',
      'TCP success',
      'UDP success',
      'physical DNS lookup failed',
      'physical DNS attempt',
      'physical DNS capacity exhausted',
      'physical DNS wait expired',
      'no physical network',
      'physical network binding failed',
      'VPN socket protection failed',
    };
    try {
      final file = File('$home/embedded-zerotier/direct-health.json');
      if (await file.length() < 32768) {
        final data = jsonDecode(await file.readAsString());
        if (data is List) {
          for (final row in data.take(64)) {
            if (row is! Map || !allowed.contains(row['event'])) continue;
            final stamp = row['timestampMs'];
            final count = row['count'];
            if (stamp is! int ||
                stamp <= 0 ||
                stamp > now ||
                count is! int ||
                count < 1)
              continue;
            final pool = row['pool'];
            final owner = row['owner'];
            final udp = row['udp'];
            final udpTrace = trace(udp);
            final dial = row['dial'];
            final dns = row['dns'];
            final owners = row['owners'];
            final targets = row['targets'];
            final pause = row['pause'];
            events.add({
              if (pause is Map &&
                  (row['event'] == 'core scheduling gap' ||
                      row['event'] == 'service scheduling gap' ||
                      row['event'] == 'UDP DNS relay degraded'))
                'pause': {
                  for (final key in const [
                    'awakeMs',
                    'sleepMs',
                    'tunArrivals',
                    'dnsStarted',
                    'dnsWritten',
                    'dnsSlow',
                    'dnsFailed',
                    'expiredFlows',
                    'expiredQueries',
                  ])
                    if (pause[key] is int && pause[key] >= 0) key: pause[key],
                },
              if (udp is Map && udpTrace != null)
                'udp': {
                  ...udpTrace,
                  for (final key in [
                    'sendAgeMs',
                    'replyAgeMs',
                    'sent',
                    'received',
                    'pending',
                  ])
                    if (udp[key] is int && udp[key] >= 0) key: udp[key],
                },
              if (row['event'] == 'physical DNS attempt' &&
                  dns is Map &&
                  const [1, 2].contains(dns['attempt']) &&
                  const [
                    'success',
                    'empty',
                    'temporary',
                    'expired',
                  ].contains(dns['result']) &&
                  dns['late'] is bool)
                'dns': {
                  for (final key in ['attempt', 'result', 'late'])
                    key: dns[key],
                  for (final key in ['nativeMs', 'queueMs', 'joins'])
                    if (dns[key] is int && dns[key] >= 0) key: dns[key],
                },
              if (owner is Map &&
                  const [
                    '',
                    'unknown',
                    'package',
                    'permission',
                    'unavailable',
                    'bridge',
                    'changed',
                  ].contains(owner['reason']) &&
                  const [
                    'direct',
                    'normal',
                    'blocked',
                  ].contains(owner['route']) &&
                  owner['hadFlow'] is bool)
                'owner': {
                  if (trace(owner['trace']) case final id?) 'trace': id,
                  for (final key in ['reason', 'route', 'hadFlow'])
                    key: owner[key],
                  for (final key in ['queueMs', 'retries', 'tuples'])
                    if (owner[key] is int && owner[key] >= 0) key: owner[key],
                },
              if (dial is Map &&
                  const ['TCP', 'UDP'].contains(dial['protocol']) &&
                  const ['literal', 'resolved'].contains(dial['source']) &&
                  const [
                    'success',
                    'timeout',
                    'network unreachable',
                    'host unreachable',
                    'refused',
                    'reset',
                    'address unavailable',
                    'unsupported family',
                    'denied',
                    'cancelled',
                    'other',
                  ].contains(dial['code']) &&
                  const [0, 32, 128].contains(dial['addressBits']))
                'dial': {
                  for (final key in [
                    'protocol',
                    'source',
                    'code',
                    'addressBits',
                  ])
                    key: dial[key],
                  for (final key in ['elapsedMs', 'linkAgeMs'])
                    if (dial[key] is int && dial[key] >= 0) key: dial[key],
                },
              if (owners is int && owners >= 1 && owners <= 64)
                'owners': owners,
              if (targets is int && targets >= 1 && targets <= 64)
                'targets': targets,
              if (pool is Map)
                'pool': {
                  for (final key in const [
                    'Opens',
                    'Restored',
                    'Allocations',
                    'Evictions',
                    'Exhausted',
                    'StorageErrors',
                    'Flushes',
                  ])
                    if (pool[key] is int && pool[key] >= 0) key: pool[key],
                },
              'ageMs': now - stamp,
              'event': row['event'],
              'count': count,
            });
          }
        }
      }
    } on FileSystemException {
      // No direct traffic recorded yet.
    } on FormatException {
      // An unreadable history must not block a live status export.
    }
    report['directEvents'] = events;
    // The current node snapshot is session-local. Read the private journal
    // independently so a stop or restart cannot hide the preceding incident.
    final paths = <Map<String, dynamic>>[];
    try {
      final file = File('$home/embedded-zerotier/path-history.json');
      if (await file.length() <= 32768) {
        final rows = jsonDecode(await file.readAsString());
        if (rows is List && rows.length <= 96) {
          for (final row in rows) {
            if (row is! Map) continue;
            final stamp = row['timestampMs'];
            final event = row['event'];
            final trace = row['trace'];
            const actions = {
              'path_observed',
              'path_probed',
              'path_retired',
              'target_heard',
              'target_traffic',
              'peer_unmapped', // Older journals
              'public_probe',
              'public_skipped',
              'public_verified',
              'wire',
              'neighbor_hint',
              'hint_state',
              'neighbor_confirmed',
              'neighbor_missing',
              'neighbor_noncanonical',
              'sdk_peer_missing',
              'no_direct_path',
              'inspection_failed',
              'demand_expired',
            };
            if (stamp is! int ||
                stamp > now ||
                stamp <= now - 86400000 ||
                (!_events.contains(event) && !actions.contains(event)))
              continue;
            final probe = row['probe'];
            final generation = probe is Map ? probe['generation'] : null;
            final wire = row['wire'];
            final tag = wire is Map ? wire['tag'] : null;
            final slot = wire is Map ? wire['slot'] : null;
            final hint = row['hint'];
            final attempt = hint is Map ? hint['attempt'] : null;
            paths.add({
              if (const {
                    'public_probe',
                    'public_skipped',
                    'public_verified',
                  }.contains(event) &&
                  probe is Map &&
                  probe['family'] is int &&
                  const {4, 6}.contains(probe['family']) &&
                  const {
                    'direct',
                    'history',
                    'rendezvous',
                  }.contains(probe['source']) &&
                  const {
                    'submitted',
                    'failed',
                    'skipped',
                    'lookup',
                    'verified',
                  }.contains(probe['result']))
                'probe': {
                  'family': probe['family'],
                  'source': probe['source'],
                  'result': probe['result'],
                  if (generation is int &&
                      generation > 0 &&
                      generation <= 0xffffffff)
                    'generation': generation,
                  for (final key in ['history', 'offer'])
                    if (const {'same', 'different'}.contains(probe[key]))
                      key: probe[key],
                },
              if (event == 'wire' &&
                  wire is Map &&
                  const {
                    'frame',
                    'multicast',
                    'control',
                    'hello',
                    'echo',
                    'push',
                    'rendezvous',
                    'ack',
                    'handshake_ack',
                    'solicitation',
                  }.contains(wire['kind']) &&
                  const {
                    'received',
                    'submitted',
                    'failed',
                  }.contains(wire['result']) &&
                  wire['family'] is int &&
                  const {4, 6}.contains(wire['family']))
                'wire': {
                  'kind': wire['kind'],
                  'family': wire['family'],
                  'result': wire['result'],
                  if (slot is int &&
                      slot > 0 &&
                      slot <= 32 &&
                      row['path'] == 'RELAY')
                    'slot': slot,
                  if (tag is String &&
                      tag.length == 12 &&
                      RegExp(r'^[a-f0-9]{12}$').hasMatch(tag))
                    'tag': tag,
                },
              if ((event == 'neighbor_hint' || event == 'hint_state') &&
                  hint is Map &&
                  attempt is int &&
                  attempt >= 1 &&
                  attempt <= 5)
                'hint': {
                  'attempt': attempt,
                  for (final key in ['identityReady', 'upstreamPath'])
                    if (hint[key] is bool) key: hint[key],
                  if (const {
                    'DIRECT',
                    'RELAY',
                    'EXPIRED',
                  }.contains(hint['route']))
                    'route': hint['route'],
                  if (const {'DIRECT', 'RELAY'}.contains(hint['firstPeerRx']))
                    'firstPeerRx': hint['firstPeerRx'],
                  if (const {
                    'queued',
                    'waiting',
                    'submitted',
                    'failed',
                    'dropped',
                    'unknown',
                    'not_observed',
                  }.contains(hint['tx']))
                    'tx': hint['tx'],
                },
              'ageMs': now - stamp,
              'event': event,
              if (trace is int && trace > 0 && trace <= 0xffffffff)
                'trace': trace,
              if (const {
                'DIRECT',
                'RELAY',
                'EXPIRED',
                'UNKNOWN',
              }.contains(row['path']))
                'path': row['path'],
              if (row['peerActivity'] == true) 'peerActivity': true,
            });
          }
        }
      }
    } on FileSystemException {
      // No node has started yet.
    } on FormatException {
      // Preserve the other diagnostics if the journal is unreadable.
    }
    report['pathEvents'] = paths;
    return utf8.encode(const JsonEncoder.withIndent('  ').convert(report));
  }

  // Construct a new document. Never serialize raw core state or exception text.
  Map<String, dynamic> _report(int build) {
    return {
      'schema': 1,
      'build': build,
      'online': online,
      'networks': [
        for (final n in networks.values)
          {
            'status': n.status,
            'addressesV4': n.addresses.where((a) => !a.contains(':')).length,
            'addressesV6': n.addresses.where((a) => a.contains(':')).length,
            'routes': n.routes.length,
          },
      ],
      'peerCount': peerCount,
      'peers': [
        for (final p in peers)
          {
            'role': p.role,
            'path': p.path,
            if (p.latencyMs >= 0) 'latencyMs': p.latencyMs,
          },
      ],
      'events': [
        for (final e in events)
          {'ageMs': timestamp - e.timestamp, 'event': e.event},
      ],
    };
  }
}
