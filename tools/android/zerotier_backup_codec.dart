import 'dart:convert';
import 'dart:typed_data';

// Bound accidental imports of profiles, logs or archives before decoding.
const _maxBytes = 64 * 1024;
const _format = 'flclashzt.networks';
final _hexId = RegExp(r'^[0-9a-fA-F]{16}$');

List<String> _validatedIds(Iterable<Object?> values) {
  final ids = <String>{};
  for (final value in values) {
    if (value is! String ||
        !_hexId.hasMatch(value) ||
        value == '0000000000000000' ||
        !ids.add(value.toLowerCase())) {
      throw const FormatException('Invalid or duplicate network ID');
    }
  }
  if (ids.isEmpty) throw const FormatException('No networks');
  return ids.toList();
}

Uint8List encodeZeroTierBackup(Iterable<String> ids) {
  final bytes = utf8.encode(
    jsonEncode({
      'format': _format,
      'version': 1,
      'networkIds': _validatedIds(ids),
    }),
  );
  if (bytes.length > _maxBytes) throw const FormatException('Backup too large');
  return bytes;
}

Future<List<String>> readZeroTierBackup(
  Stream<List<int>> chunks,
  Iterable<String> existing,
) async {
  final bytes = BytesBuilder(copy: false);
  await for (final chunk in chunks) {
    if (bytes.length + chunk.length > _maxBytes) {
      throw const FormatException('Backup too large');
    }
    bytes.add(chunk);
  }

  final data = jsonDecode(utf8.decode(bytes.takeBytes()));
  if (data is! Map<String, dynamic> ||
      data.length != 3 ||
      data['format'] != _format ||
      data['version'] is! int ||
      data['version'] != 1 ||
      data['networkIds'] is! List) {
    throw const FormatException('Unsupported ZeroTier backup');
  }

  final ids = _validatedIds(data['networkIds'] as List);
  final present = existing.map((id) => id.toLowerCase()).toSet();
  return ids.where((id) => !present.contains(id)).toList();
}
