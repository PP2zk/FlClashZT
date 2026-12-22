import 'dart:async';
import 'dart:convert';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/plugins/app.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/ui/ui.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter/services.dart';

import 'zerotier_backup.dart';
import 'zerotier_status.dart';

String _label(BuildContext context, String en, String zh) =>
    Localizations.localeOf(context).languageCode == 'zh' ? zh : en;

String zeroTierNetworksLabel(BuildContext context) =>
    _label(context, 'ZeroTier Networks', 'ZeroTier 网络');

typedef _Network = ({String id, List<String> routes});

class ZeroTierNetworksView extends StatefulWidget {
  const ZeroTierNetworksView({super.key, this.header, this.visible = true});

  final Widget? header;
  final bool visible;

  @override
  State<ZeroTierNetworksView> createState() => _ZeroTierNetworksViewState();
}

class _ZeroTierNetworksViewState extends State<ZeroTierNetworksView>
    with WidgetsBindingObserver {
  List<_Network>? _networks;
  String? _error;
  bool _saving = false;

  List<_Network> _decode(String payload) => (jsonDecode(payload) as List)
      .map(
        (row) => (
          id: row['id'] as String,
          routes: List<String>.from(row['routes'] as List),
        ),
      )
      .toList();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _load();
    _watch();
  }

  ZeroTierStatus? _status;
  Timer? _timer;
  bool _reading = false;
  bool _paused = false;
  bool _busy = false;
  bool _checked = false;
  final _openNetworks = <String>{};
  final _openPeers = <String>{};
  int _attempts = 0;
  bool get _locked => _saving || _busy;

  @override
  void didUpdateWidget(ZeroTierNetworksView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.visible != oldWidget.visible) _watch();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _paused = state != AppLifecycleState.resumed;
    _watch();
  }

  void _watch() {
    _timer?.cancel();
    _timer = null;
    if (!widget.visible || _paused) {
      _openNetworks.clear();
      _openPeers.clear();
      _status = null;
      _checked = false;
      return;
    }
    _attempts = 0;
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _refresh());
    _refresh();
  }

  Future<void> _refresh() async {
    if (_reading || _timer == null) return;
    _reading = true;
    final timer = _timer;
    ZeroTierStatus? status;
    try {
      status = await ZeroTierStatus.read(await appPath.homeDirPath);
    } catch (_) {
      // A stop or restart can remove the file between stat and read.
    } finally {
      _reading = false;
    }
    if (!mounted || timer != _timer) return;
    _attempts++;
    if (status == null && _status == null && (_checked || _attempts < 2)) {
      return;
    }
    setState(() {
      _openNetworks.removeWhere((id) => status?.networks[id] == null);
      _openPeers.removeWhere(
        (id) => status?.peers.any((p) => p.id == id) != true,
      );
      _status = status;
      _checked = true;
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _action(String action) async {
    if (_locked || _networks == null) return;
    final networks = _networks!;
    final ids = networks.map((n) => n.id);
    setState(() => _busy = true);
    try {
      if (action == 'backup') {
        await exportZeroTierNetworks(context, ids);
      } else if (action == 'restore') {
        final added = await restoreZeroTierNetworks(context, ids);
        if (!mounted || added == null || added.isEmpty) return;
        final error = await _save([
          ...networks,
          for (final id in added) (id: id, routes: <String>[]),
        ]);
        if (mounted && error != null) await App().tip(error);
      } else if (action == 'diagnostics') {
        final status = _status;
        final bytes = await ZeroTierStatus.exportDiagnostics(
          await appPath.homeDirPath,
          int.tryParse(globalState.packageInfo.buildNumber) ?? 0,
          status,
        );
        final path = await picker.saveFile('FlClashZT-diagnostics.json', bytes);
        if (mounted && path != null) {
          await App().tip(_label(context, 'Diagnostics saved.', '已保存诊断日志。'));
        }
      }
    } catch (_) {
      if (mounted) {
        await App().tip(_label(context, 'File operation failed.', '文件操作失败。'));
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _labelForStatus(String value) => switch (value) {
    'OK' => _label(context, 'Joined', '已加入'),
    'ACCESS_DENIED' => _label(
      context,
      'Access denied · Check controller authorization',
      '拒绝访问 · 请检查控制器授权',
    ),
    'REQUESTING_CONFIGURATION' => _label(
      context,
      'Requesting configuration',
      '正在请求配置',
    ),
    'NOT_FOUND' => _label(context, 'Network not found', '未找到网络'),
    'PORT_ERROR' => _label(context, 'Port error', '端口错误'),
    'CLIENT_TOO_OLD' => _label(context, 'Update required', '需要更新客户端'),
    'AUTHENTICATION_REQUIRED' => _label(
      context,
      'Authentication required',
      '需要身份验证',
    ),
    _ => _label(context, 'Unknown', '未知'),
  };

  Widget _summary(List<_Network> networks) {
    final status = _status;
    final text = switch (status) {
      null when !_checked => _label(context, 'Checking status…', '正在获取状态…'),
      null when networks.isEmpty => _label(
        context,
        'Add a network or restore a backup.',
        '添加网络或从备份恢复。',
      ),
      ZeroTierStatus(online: true) => _label(context, 'Online', '在线'),
      _ => _label(context, 'Offline', '离线'),
    };
    return ListItem(
      leading: const GlyphIcon(AppGlyphs.cloudSync),
      title: Text(text),
      subtitle: status == null
          ? null
          : SelectableText('Node ID  ${status.nodeId}'),
      trailing: PopupAnchor(
        targetBuilder: (open) => IconButton(
          tooltip: _label(context, 'Network actions', '网络操作'),
          onPressed: _locked ? null : open,
          icon: const GlyphIcon(AppGlyphs.moreCircle),
        ),
        popupBuilder: (_) => PopupMenu(
          items: [
            PopupMenuItem(
              glyph: AppGlyphs.upload,
              label: _label(context, 'Back up network IDs', '备份网络 ID'),
              onPressed: networks.isEmpty ? null : () => _action('backup'),
            ),
            PopupMenuItem(
              glyph: AppGlyphs.importFile,
              label: _label(context, 'Restore networks', '恢复网络'),
              onPressed: () => _action('restore'),
            ),
            PopupMenuItem(
              glyph: AppGlyphs.info,
              label: _label(context, 'Export redacted diagnostics', '导出脱敏诊断日志'),
              onPressed: () => _action('diagnostics'),
            ),
          ],
        ),
      ),
    );
  }

  void _toggle(Set<String> open, String id) => setState(() {
    if (!open.remove(id)) open.add(id);
  });

  Widget _addressTitle(String text, bool expanded) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Flexible(child: Text(text)),
      const SizedBox(width: 6),
      GlyphIcon(expanded ? AppGlyphs.chevronUp : AppGlyphs.chevronDown),
    ],
  );

  Widget _networkTile(int index) {
    final network = _networks![index];
    final live = _status?.networks[network.id];
    final name = live?.name.trim() ?? '';
    final title = name.isEmpty ? network.id : name;
    final hasDetails =
        live != null && (live.addresses.isNotEmpty || live.routes.isNotEmpty);
    final expanded = hasDetails && _openNetworks.contains(network.id);
    final lines = [
      if (name.isNotEmpty) network.id,
      if (live != null)
        _labelForStatus(live.status)
      else if (_status != null)
        _label(context, 'Pending VPN restart', '等待重启 VPN'),
      if (expanded) ...live.addresses,
      if (expanded && live.routes.isNotEmpty)
        '${_label(context, "Routes", "路由")} · ${live.routes.join(", ")}',
    ];
    return ListItem(
      key: ValueKey(network.id),
      leading: const GlyphIcon(AppGlyphs.link),
      title: hasDetails ? _addressTitle(title, expanded) : Text(title),
      subtitle: lines.isEmpty ? null : Text(lines.join('\n')),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (expanded)
            IconButton(
              tooltip: context.appLocalizations.edit,
              onPressed: _locked ? null : () => _edit(index),
              icon: const GlyphIcon(AppGlyphs.edit),
            ),
          IconButton(
            tooltip: context.appLocalizations.delete,
            onPressed: _locked ? null : () => _remove(index),
            icon: const GlyphIcon(AppGlyphs.delete),
          ),
        ],
      ),
      onTap: _locked
          ? null
          : hasDetails
          ? () => _toggle(_openNetworks, network.id)
          : () => _edit(index),
    );
  }

  bool _expanded = false;

  Widget _peers(ZeroTierStatus status) {
    final peers = status.peers;
    final count = status.peerCount > peers.length
        ? '${peers.length}/${status.peerCount}'
        : '${peers.length}';
    return generateSection(
      items: [
        ListItem(
          title: Text('${_label(context, "Peers", "节点")} · $count'),
          subtitle: Text(
            _label(
              context,
              'Last received in 30 s · All networks',
              '最近 30 秒接收路径 · 所有网络',
            ),
          ),
          trailing: GlyphIcon(
            _expanded ? AppGlyphs.chevronUp : AppGlyphs.chevronDown,
          ),
          onTap: () => setState(() {
            _expanded = !_expanded;
            if (!_expanded) _openPeers.clear();
          }),
        ),
        if (_expanded)
          for (final peer in peers)
            ListItem(
              title: _addressTitle(peer.id, _openPeers.contains(peer.id)),
              subtitle: Text(
                [
                  peer.role,
                  if (_openPeers.contains(peer.id)) ...[
                    ...peer.addresses,
                    for (final ip in peer.lastKnownAddresses)
                      '${_label(context, "Last known", "历史地址")} · $ip',
                    if (peer.addresses.isEmpty && peer.lastKnownAddresses.isEmpty)
                      _label(context, 'No virtual IP available', '暂无虚拟 IP'),
                  ],
                ].join('\n'),
              ),
              onTap: () => _toggle(_openPeers, peer.id),
              trailing: Text(
                [
                  switch (peer.path) {
                    'DIRECT' => _label(context, 'Direct', '直连'),
                    'RELAY' => _label(context, 'Relay', '中继'),
                    _ => _label(context, 'Unknown', '未知'),
                  },
                  if (peer.latencyMs >= 0) '${peer.latencyMs} ms',
                ].join(' · '),
              ),
            ),
      ],
    );
  }

  Future<void> _load() async {
    try {
      final payload = await App().methodChannel.invokeMethod<String>(
        'getZeroTierNetworks',
      );
      if (mounted) setState(() => _networks = _decode(payload!));
    } on PlatformException catch (error) {
      if (mounted) setState(() => _error = error.message ?? error.code);
    }
  }

  Future<String?> _save(List<_Network> networks) async {
    setState(() => _saving = true);
    try {
      final payload = jsonEncode(
        networks.map((n) => {'id': n.id, 'routes': n.routes}).toList(),
      );
      final stored = await App().methodChannel.invokeMethod<String>(
        'setZeroTierNetworks',
        payload,
      );
      if (!mounted) return null;
      setState(() => _networks = _decode(stored!));
      await App().tip(
        _label(context, 'Applied on the next VPN start.', '下次启动 VPN 时生效。'),
      );
      return null;
    } on PlatformException catch (error) {
      return error.message ?? error.code;
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _edit([int? index]) async {
    final networks = _networks!;
    final previous = index == null ? null : networks[index];
    final input = await dialogs.showCommonDialog<String>(
      context: context,
      child: InputDialog(
        title: _label(context, 'ZeroTier Network', 'ZeroTier 网络'),
        labelText: _label(context, 'Network ID', '网络 ID'),
        value: previous?.id ?? '',
        validator: (value) {
          final id = value?.trim().toLowerCase() ?? '';
          if (!RegExp(r'^[0-9a-f]{16}$').hasMatch(id) ||
              id == '0000000000000000') {
            return _label(
              context,
              'Enter a 16-digit hex ID.',
              '请输入 16 位十六进制 ID。',
            );
          }
          if (id != previous?.id && networks.any((n) => n.id == id)) {
            return _label(context, 'Already added.', '已添加此网络。');
          }
          return null;
        },
      ),
    );
    if (!mounted || input == null) return;
    final id = input.trim().toLowerCase();
    if (previous?.id == id) return;
    final edited = (id: id, routes: <String>[]);
    final updated = [...networks];
    if (index == null) {
      updated.add(edited);
    } else {
      updated[index] = edited;
    }
    final error = await _save(updated);
    if (mounted && error != null) await App().tip(error);
  }

  Future<void> _remove(int index) async {
    final networks = _networks!;
    final confirmed = await dialogs.showMessage(
      context: context,
      title: context.appLocalizations.delete,
      confirmText: context.appLocalizations.delete,
      destructive: true,
      message: TextSpan(text: networks[index].id),
    );
    if (mounted && confirmed == true) {
      final error = await _save([...networks]..removeAt(index));
      if (mounted && error != null) await App().tip(error);
    }
  }

  @override
  Widget build(BuildContext context) {
    final networks = _networks;
    return Scaffold(
      title: zeroTierNetworksLabel(context),
      header: widget.header,
      body: networks == null
          ? Center(
              child: _error == null ? const ActivityIndicator() : Text(_error!),
            )
          : Builder(
              // The scaffold has already reserved space for the section bar.
              builder: (bodyContext) => ListView(
                padding: bodyContext.listInsets.page().copyWith(
                  top: bodyContext.sectionsTopPadding,
                  bottom: 16 + bodyContext.bottomInset,
                ),
                children: [
                  generateSection(atTop: true, items: [_summary(networks)]),
                  ListHeader(
                    title: _label(context, 'Networks', '网络'),
                    padding: listHeaderPaddingOf(
                      bodyContext,
                    ).copyWith(top: 12.mAp(bodyContext)),
                  ),
                  generateSection(
                    atTop: true,
                    items: [
                      for (var i = 0; i < networks.length; i++) _networkTile(i),
                      ListItem(
                        leading: const GlyphIcon(AppGlyphs.addCircle),
                        title: Text(_label(context, 'Add Network', '添加网络')),
                        onTap: _locked ? null : _edit,
                      ),
                    ],
                    footer: _label(
                      context,
                      'Addresses and routes come from ZeroTier Central.',
                      '地址和路由由 ZeroTier Central 下发。',
                    ),
                  ),
                  if (_status case final status?) _peers(status),
                ],
              ),
            ),
    );
  }
}
