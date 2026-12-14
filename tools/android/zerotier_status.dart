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

  // Construct a new document. Never serialize raw core state or exception text.
  Uint8List diagnostics(int build) {
    final report = {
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
    return utf8.encode(const JsonEncoder.withIndent('  ').convert(report));
  }
}
