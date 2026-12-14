import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/plugins/app.dart';
import 'package:flutter/widgets.dart';

import 'zerotier_backup_codec.dart';

String _label(BuildContext context, String en, String zh) =>
    Localizations.localeOf(context).languageCode == 'zh' ? zh : en;

Future<void> exportZeroTierNetworks(
  BuildContext context,
  Iterable<String> ids,
) async {
  try {
    final path = await picker.saveFile(
      'FlClashZT-networks.json',
      encodeZeroTierBackup(ids),
    );
    if (path != null && context.mounted) {
      App().tip(_label(context, 'Network IDs exported.', '网络 ID 已导出。'));
    }
  } catch (_) {
    if (context.mounted) {
      App().tip(_label(context, 'Could not export network IDs.', '无法导出网络 ID。'));
    }
  }
}

/// Returns only confirmed additions. The caller saves them using the same
/// native validation and atomic write as a manually added network.
Future<List<String>?> restoreZeroTierNetworks(
  BuildContext context,
  Iterable<String> existing,
) async {
  final List<String> additions;
  try {
    final file = await picker.pickerFile();
    if (file == null) return null;
    additions = await readZeroTierBackup(file.readAsByteStream(), existing);
  } on FormatException {
    if (context.mounted) {
      App().tip(
        _label(
          context,
          'Choose a valid FlClashZT network backup (.json, up to 64 KiB).',
          '请选择有效的 FlClashZT 网络备份文件（.json，最大 64 KiB）。',
        ),
      );
    }
    return null;
  } catch (_) {
    if (context.mounted) {
      App().tip(_label(context, 'Could not read the backup.', '无法读取备份文件。'));
    }
    return null;
  }
  if (!context.mounted) return null;
  if (additions.isEmpty) {
    App().tip(
      _label(context, 'All networks are already configured.', '这些网络均已添加。'),
    );
    return null;
  }

  final confirmed = await dialogs.showMessage(
    context: context,
    title: _label(context, 'Restore ZeroTier networks', '恢复 ZeroTier 网络'),
    message: TextSpan(
      text: [
        _label(
          context,
          'Only add networks you trust. These IDs will be added on the next VPN start. Existing networks and this device’s identity stay unchanged. A new device may need authorization.',
          '请只添加可信网络。下次启动 VPN 时将加入以下网络，保留现有网络和本机身份。新设备可能需要授权。',
        ),
        '',
        ...additions,
      ].join('\n'),
    ),
    confirmText: _label(
      context,
      'Add (${additions.length})',
      '添加（${additions.length}）',
    ),
  );
  return confirmed == true ? additions : null;
}
