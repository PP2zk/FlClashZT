// Run in the generated Flutter tree (see DEVICE_TESTS.md).
import 'dart:convert';
import 'dart:io';

import 'package:fl_clash/common/constant.dart' show packageName;
import 'package:fl_clash/views/config/network.dart' show VpnSections;
import 'package:flutter/services.dart';
import 'package:fl_clash/plugins/app.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/ui/ui.dart' show ListItem;
import 'package:fl_clash/views/profiles/zerotier_networks.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';

import 'helpers/test_app.dart';

class _Paths extends PathProviderPlatform {
  _Paths(this.home);
  final String home;
  @override
  Future<String> getApplicationSupportPath() async => home;
  @override
  Future<String> getApplicationCachePath() async => home;
  @override
  Future<String> getTemporaryPath() async => home;
  @override
  Future<String> getDownloadsPath() async => home;
}

void main() {
  testWidgets(
    'VPN battery status is read-only until tapped and refreshes on resume',
    (tester) async {
      tester.view.physicalSize = const Size(360, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      var exempt = false;
      var opens = 0;
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('$packageName/battery'),
        (call) async {
          if (call.method == 'vpnBatteryExempt') return exempt;
          expect(call.method, 'vpnBatterySettings');
          opens++;
          return true;
        },
      );
      await tester.pumpWidget(
        const TestApp(
          wrapInProviderScope: true,
          locale: Locale('en'),
          child: SingleChildScrollView(child: VpnSections()),
        ),
      );
      await tester.pumpAndSettle();
      final hint = find.textContaining('Not exempt');
      expect(opens, 0);
      await tester.ensureVisible(hint);
      await tester.tap(hint);
      await tester.pumpAndSettle();
      expect(opens, 1);
      exempt = true;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.textContaining('Exempt.'), findsOneWidget);
      expect(opens, 1);
    },
  );
  testWidgets(
    'Network status, peer paths and backup actions on a narrow phone',
    (tester) async {
      final home = Directory.systemTemp.createTempSync('zt-ui-');
      final original = PathProviderPlatform.instance;
      PathProviderPlatform.instance = _Paths(home.path);
      addTearDown(() {
        PathProviderPlatform.instance = original;
        home.deleteSync(recursive: true);
      });
      final dir = Directory('${home.path}/embedded-zerotier')..createSync();
      const id = '0123456789abcdef';
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        App().methodChannel,
        (call) async {
          expect(call.method, 'getZeroTierNetworks');
          return jsonEncode([
            {'id': id, 'routes': []},
          ]);
        },
      );
      await tester.binding.setSurfaceSize(const Size(360, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final snapshot = File('${dir.path}/status.json');
      snapshot.writeAsStringSync(
        jsonEncode({
          'timestampMs': DateTime.now().millisecondsSinceEpoch,
          'nodeId': '0102030405',
          'online': true,
          'networks': [
            {
              'id': id,
              'name': 'Test network',
              'status': 'OK',
              'addresses': ['192.0.2.51', '2001:db8::5'],
              'routes': ['192.0.2.0/24'],
            },
          ],
          'peers': [
            {
              'id': '0000000002',
              'addresses': ['192.0.2.52', '2001:db8::6'],
              'role': 'LEAF',
              'path': 'DIRECT',
              'latencyMs': 9,
            },
            {'id': '0000000003', 'role': 'LEAF', 'path': 'RELAY'},
          ],
        }),
      );
      await tester.pumpWidget(
        TestApp(
          locale: const Locale('en'),
          overrides: [
            viewSizeProvider.overrideWithBuild((_, _) => const Size(360, 800)),
          ],
          child: const ZeroTierNetworksView(
            header: SizedBox(key: ValueKey('section-bar'), height: 48),
          ),
        ),
      );
      for (var i = 0; i < 40 && find.text('Online').evaluate().isEmpty; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 25)),
        );
        await tester.pump(const Duration(milliseconds: 50));
      }
      expect(find.text('Online'), findsOneWidget);
      final onlineHeight = tester.getSize(find.text('Online')).height;
      expect(find.text('Offline'), findsNothing);
      final header = find.byKey(const ValueKey('section-bar'));
      final list = find.byType(ListView);
      expect(tester.getTopLeft(list).dy, tester.getBottomLeft(header).dy);
      final padding = tester.widget<ListView>(list).padding!;
      expect(padding.resolve(TextDirection.ltr).top, 0);
      void checkNetworkHeading() {
        final status = find.byType(ListItem).first;
        final heading = find.text('Networks');
        final network = find.byKey(const ValueKey(id));
        expect(heading, findsOneWidget);
        final above =
            tester.getTopLeft(heading).dy - tester.getBottomLeft(status).dy;
        final below =
            tester.getTopLeft(network).dy - tester.getBottomLeft(heading).dy;
        expect(above, inInclusiveRange(1, 12));
        expect(below, inExclusiveRange(0, above));
      }

      checkNetworkHeading();
      expect(find.text('Add Network'), findsOneWidget);
      expect(find.textContaining('192.0.2.'), findsNothing);
      expect(find.textContaining('2001:db8'), findsNothing);
      await tester.tap(find.text('Test network'));
      await tester.pumpAndSettle();
      expect(find.textContaining('192.0.2.0/24'), findsOneWidget);
      expect(find.textContaining('2001:db8::5'), findsOneWidget);
      await tester.tap(find.text('Test network'));
      await tester.pumpAndSettle();
      expect(find.textContaining('192.0.2.'), findsNothing);
      expect(find.textContaining('2001:db8'), findsNothing);
      await tester.tap(find.text('Peers · 2'));
      await tester.pumpAndSettle();
      expect(find.text('Direct · 9 ms'), findsOneWidget);
      expect(find.textContaining('192.0.2.52'), findsNothing);
      await tester.tap(find.text('0000000002'));
      await tester.pumpAndSettle();
      expect(find.text('LEAF\n192.0.2.52\n2001:db8::6'), findsOneWidget);
      await tester.tap(find.text('0000000002'));
      await tester.pumpAndSettle();
      expect(find.textContaining('192.0.2.52'), findsNothing);
      expect(find.text('LEAF'), findsNWidgets(2));
      expect(find.text('Relay'), findsOneWidget);
      final empty = find.text('LEAF\nNo virtual IP available');
      final relay = find.text('0000000003');
      expect(empty, findsNothing);
      await tester.ensureVisible(relay);
      await tester.tap(relay);
      await tester.pumpAndSettle();
      expect(empty, findsOneWidget);

      Future<void> refresh(bool active, Finder expected) async {
        final data = jsonDecode(snapshot.readAsStringSync());
        data['timestampMs'] = DateTime.now().millisecondsSinceEpoch;
        final peer = data['peers'][1];
        peer['addresses'] = active ? ['192.0.2.53'] : [];
        peer['lastKnownAddresses'] = active ? [] : ['192.0.2.53'];
        snapshot.writeAsStringSync(jsonEncode(data));
        await tester.pump(const Duration(seconds: 2));
        for (var i = 0; i < 40 && expected.evaluate().isEmpty; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump(const Duration(milliseconds: 50));
        }
        expect(expected, findsOneWidget);
      }

      final learned = find.text('LEAF\n192.0.2.53');
      await refresh(true, learned);
      expect(empty, findsNothing);
      await refresh(false, find.text('LEAF\nLast known · 192.0.2.53'));
      expect(learned, findsNothing);
      await tester.tap(relay);
      await tester.pumpAndSettle();
      expect(find.textContaining('192.0.2.53'), findsNothing);
      await tester.ensureVisible(find.text('Networks'));
      await tester.tap(
        find.byWidgetPredicate(
          (widget) =>
              widget is GlyphIcon && widget.glyph == AppGlyphs.moreCircle,
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Back up network IDs'), findsOneWidget);
      expect(find.text('Restore networks'), findsOneWidget);
      expect(find.text('Export redacted diagnostics'), findsOneWidget);
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();
      snapshot.deleteSync();
      await tester.pump(const Duration(seconds: 2));
      for (
        var i = 0;
        i < 40 && find.text('Online').evaluate().isNotEmpty;
        i++
      ) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 25)),
        );
        await tester.pump(const Duration(milliseconds: 50));
      }
      expect(find.text('Online'), findsNothing);
      expect(find.text('Relay'), findsNothing);
      expect(find.text(id), findsOneWidget);
      final offline = find.text('Offline');
      expect(offline, findsOneWidget);
      expect(tester.getSize(offline).height, onlineHeight);
      checkNetworkHeading();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
