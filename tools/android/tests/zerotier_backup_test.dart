import 'dart:convert';

import '../zerotier_backup_codec.dart';

const first = '0011223344556677';
const second = 'fedcba9876543210';

Future<void> reject(List<int> input) async {
  try {
    await readZeroTierBackup(Stream.value(input), [first]);
  } on FormatException {
    return;
  }
  throw StateError('An invalid backup was accepted');
}

Future<void> main() async {
  final bytes = encodeZeroTierBackup([first, second.toUpperCase()]);
  final data = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
  if (data.length != 3 ||
      data['format'] != 'flclashzt.networks' ||
      data['version'] != 1 ||
      jsonEncode(data['networkIds']) != jsonEncode([first, second])) {
    throw StateError('Export format or ID normalization changed');
  }
  final additions = await readZeroTierBackup(
    Stream.fromIterable([bytes.sublist(0, 7), bytes.sublist(7)]),
    [first],
  );
  if (additions.length != 1 || additions.single != second) {
    throw StateError('Unexpected merge result');
  }
  final repeated = await readZeroTierBackup(Stream.value(bytes), [
    first,
    second.toUpperCase(),
  ]);
  if (repeated.isNotEmpty)
    throw StateError('Repeated import would change the list');

  for (final invalid in [
    [],
    [first, '0000000000000000'],
    [second, second.toUpperCase()],
    [first, '001122334455667g'],
    [first, '123'],
    [first, 1234567812345678],
    [
      {
        'id': first,
        'routes': ['0.0.0.0/0'],
      },
    ],
  ]) {
    await reject(utf8.encode(jsonEncode({...data, 'networkIds': invalid})));
  }
  for (final invalid in [
    {...data, 'format': 'flclashzt.diagnostics'},
    {...data, 'version': 2},
    {...data, 'identity': 'secret'},
    {'profiles': []},
  ]) {
    await reject(utf8.encode(jsonEncode(invalid)));
  }
  await reject([0xff]);
  await reject([...bytes, ...List.filled(64 * 1024, 32)]);
}
