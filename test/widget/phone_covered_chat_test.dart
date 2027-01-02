// On a phone one chat can lie over another, and a join selects a channel without
// opening it: what comes for a channel nobody sees stays unread, the chat on top keeps
// its own place, and the one below is read once it is back in front.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_local_notifications_platform_interface/flutter_local_notifications_platform_interface.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hollow/src/core/providers/app_lifecycle_provider.dart';
import 'package:hollow/src/core/providers/channel_chat_provider.dart';
import 'package:hollow/src/core/providers/channel_on_screen_provider.dart';
import 'package:hollow/src/core/providers/channel_provider.dart';
import 'package:hollow/src/core/providers/chat_provider.dart';
import 'package:hollow/src/core/providers/event_provider.dart';
import 'package:hollow/src/core/providers/member_panel_provider.dart';
import 'package:hollow/src/core/providers/notification_provider.dart';
import 'package:hollow/src/core/providers/selected_peer_provider.dart';
import 'package:hollow/src/core/providers/server_provider.dart';
import 'package:hollow/src/core/providers/system_notification_provider.dart';
import 'package:hollow/src/core/providers/unread_provider.dart';
import 'package:hollow/src/rust/api/network.dart';
import 'package:hollow/src/rust/api/storage.dart' as storage_api;
import 'package:hollow/src/rust/api/storage_node.dart' as node_api;
import 'package:hollow/src/rust/frb_generated.dart';
import 'package:hollow/src/theme/hollow_theme_data.dart';
import 'package:hollow/src/ui/chat/chat_pane_shared.dart';
import 'package:hollow/src/ui/mobile/channel_on_screen_route.dart';
import 'package:hollow/src/ui/mobile/mobile_chat_route.dart';
import 'package:hollow/src/ui/mobile/mobile_notification_banner.dart';
import 'package:hollow/src/ui/mobile/mobile_page_route.dart';
import 'package:scrollable_positioned_list/scrollable_positioned_list.dart';

import '../helpers/test_app.dart';
import '../helpers/test_data.dart';

const _t0 = 1700000000000;
const _key = '$kServerId1:$kChannelId1';

class _Db implements RustLibApi {
  final rows = <storage_api.StoredChannelMessage>[];

  storage_api.StoredChannelMessage row(int i) =>
      storage_api.StoredChannelMessage(
          id: i,
          serverId: kServerId1,
          channelId: kChannelId1,
          senderId: 'ann',
          text: 'post $i.',
          isMine: false,
          timestamp: _t0 + i * 1000,
          messageId: 'mid$i');

  @override
  Future<List<storage_api.StoredChannelMessage>>
      crateApiStorageLoadChannelMessages(
              {required String serverId,
              required String channelId,
              required int limit}) async =>
          [...rows];

  @override
  Future<List<storage_api.StoredMessage>> crateApiStorageLoadMessages(
          {required String peerId, required int limit}) async =>
      [
        for (var i = 0; i < 100; i++)
          storage_api.StoredMessage(
              id: i,
              peerId: peerId,
              text: 'dm $i.',
              isMine: false,
              timestamp: _t0 + i * 1000,
              messageId: 'dm$i'),
      ];

  @override
  Future<List<storage_api.StoredReaction>> crateApiStorageLoadReactions(
          {required List<String> messageIds}) async =>
      const [];

  @override
  Future<List<node_api.LargeSendFfi>>
      crateApiStorageNodeStorageNodeLargeSends() async => const [];

  @override
  Future<void> crateApiStorageSaveSetting(
      {required String key, required String value}) async {}

  @override
  dynamic noSuchMethod(Invocation invocation) => Completer<Never>().future;
}

class _QuietTray extends FlutterLocalNotificationsPlatform {}

class _Phone extends OsNotificationSink {
  @override
  bool get isMobile => true;
}

class _Levels extends NotificationSettingsNotifier {
  @override
  NotificationSettingsState build() => const NotificationSettingsState();
}

final _db = _Db();

Future<void> _settle(WidgetTester tester) async {
  for (var i = 0; i < 8; i++) {
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
  }
}

NavigatorState _nav(WidgetTester tester) =>
    tester.state<NavigatorState>(find.byType(Navigator).first);

/// The channel selected, and opened on the phone unless [open] is false.
Future<ProviderContainer> _pump(WidgetTester tester, {bool open = true}) async {
  _db.rows
    ..clear()
    ..addAll([for (var i = 0; i < 150; i++) _db.row(i)]);
  tester.view.physicalSize = const Size(400, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(ProviderScope(
    overrides: hollowTestOverrides(extra: [
      mobileShellActiveProvider.overrideWith((_) => true),
      selectedServerProvider.overrideWith((_) => kServerId1),
      selectedChannelProvider.overrideWith((_) => kChannelId1),
      channelChatProvider.overrideWith(ChannelChatNotifier.new),
      chatProvider.overrideWith(ChatNotifier.new),
      unreadProvider.overrideWith(UnreadNotifier.new),
      notificationSettingsProvider.overrideWith(_Levels.new),
      osNotificationSinkProvider.overrideWithValue(_Phone()),
    ]),
    child: MaterialApp(
      navigatorObservers: [pageRouteObserver],
      theme: HollowThemeData.dark(),
      home: const Scaffold(body: Text('home')),
    ),
  ));
  final c = ProviderScope.containerOf(tester.element(find.text('home')));
  c.read(appLifecycleProvider.notifier).state = AppLifecycleState.resumed;
  if (open) {
    unawaited(_nav(tester).push(hollowMobileRoute<void>(
      settings: const RouteSettings(name: MobileChatRoute.routeName),
      builder: (_) => const MobileChatRoute(
          serverId: kServerId1, channelId: kChannelId1, channelName: 'general'),
    )));
  }
  await _settle(tester);
  return c;
}

/// As a member's profile sheet does.
Future<void> _dmOver(WidgetTester tester, ProviderContainer c) async {
  c.read(selectedPeerProvider.notifier).state = kFriendPeerId1;
  unawaited(_nav(tester).push(hollowMobileRoute<void>(
    settings: const RouteSettings(name: MobileChatRoute.routeName),
    builder: (_) => const MobileChatRoute(peerId: kFriendPeerId1),
  )));
  await _settle(tester);
}

Future<void> _back(WidgetTester tester) async {
  _nav(tester).pop();
  await _settle(tester);
}

Future<void> _scrollUp(WidgetTester tester) async {
  await tester.drag(
      find.byType(ScrollablePositionedList).last, const Offset(0, 900));
  await _settle(tester);
}

Future<void> _post(WidgetTester tester, ProviderContainer c, int i,
    {bool mention = false}) async {
  final r = _db.row(i);
  _db.rows.add(r);
  c.read(eventStreamProvider.notifier).debugDispatch(
      NetworkEvent.channelMessageReceived(
          serverId: kServerId1,
          channelId: kChannelId1,
          fromPeer: r.senderId,
          text: r.text,
          timestamp: r.timestamp,
          messageId: r.messageId!,
          replyToMid: '',
          mentionsMe: mention,
          duplicate: false,
          isOwn: false));
  await _settle(tester);
}

int _unread(ProviderContainer c) =>
    c.read(unreadProvider).channelUnreadCount(kServerId1, kChannelId1);

String? _seen(ProviderContainer c) =>
    c.read(unreadProvider).channelLastSeen[_key];

void main() {
  setUpAll(() {
    RustLib.initMock(api: _db);
    FlutterLocalNotificationsPlatform.instance = _QuietTray();
  });

  testWidgets('a post in the covered channel waits until it is back in front',
      (tester) async {
    final c = await _pump(tester);
    expect(_seen(c), 'mid149');
    await _dmOver(tester, c);
    await _scrollUp(tester);
    expect(c.read(chatAtBottomProvider), isFalse, reason: 'premise');
    await _post(tester, c, 150);
    expect(c.read(chatAtBottomProvider), isFalse,
        reason: 'the DM on top keeps its own place');
    expect(_unread(c), 1);
    expect(_seen(c), 'mid149');
    await _back(tester);
    expect(c.read(chatAtBottomProvider), isTrue);
    expect(_unread(c), 0);
    expect(_seen(c), 'mid150');
    await tester.pump(const Duration(seconds: 1));
  });

  testWidgets('a channel left scrolled up is still unread after the DM over it',
      (tester) async {
    final c = await _pump(tester);
    await _scrollUp(tester);
    await _dmOver(tester, c);
    expect(c.read(chatAtBottomProvider), isTrue);
    await _post(tester, c, 150);
    await _back(tester);
    expect(c.read(chatAtBottomProvider), isFalse);
    expect(_unread(c), 1);
    expect(find.byType(UnreadJumpPill), findsOneWidget);
    await tester.pump(const Duration(seconds: 1));
  });

  testWidgets('a channel a join selected but nobody opened counts its posts',
      (tester) async {
    final c = await _pump(tester, open: false);
    await _post(tester, c, 150);
    c.read(eventStreamProvider.notifier).debugDispatch(
        const NetworkEvent.channelNotificationHint(
            serverId: kServerId1,
            channelId: kChannelId1,
            fromPeer: 'ann',
            messageId: 'mid151',
            mentionsMe: false));
    expect(_unread(c), 2);
    await tester.pump(const Duration(seconds: 1));
  });

  testWidgets('a tap on the banner of a mention in the open channel shows the post',
      (tester) async {
    final c = await _pump(tester);
    await _scrollUp(tester);
    await _post(tester, c, 150, mention: true);
    expect(find.textContaining('post 150.').hitTestable(), findsOneWidget,
        reason: 'only the banner, the chat holds it back');
    await tester.tap(find.descendant(
        of: find.byType(MobileInChatBanner),
        matching: find.textContaining('post 150.')));
    await _settle(tester);
    await tester.pump(const Duration(seconds: 2));
    expect(
        find
            .descendant(
                of: find.byType(ScrollablePositionedList),
                matching: find.textContaining('post 150.'))
            .hitTestable(),
        findsOneWidget);
    await tester.pump(const Duration(seconds: 6));
    await _settle(tester);
  });
}
