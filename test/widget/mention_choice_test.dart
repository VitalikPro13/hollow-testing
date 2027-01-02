// Mentions by person: a pick says which Alex is meant, and a name several members have
// asks "Which Alex?" before the message leaves. Both composers, desktop and phone.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_local_notifications_platform_interface/flutter_local_notifications_platform_interface.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hollow/src/core/mention_picks.dart';
import 'package:hollow/src/core/models/channel_chat_message.dart';
import 'package:hollow/src/core/peer_id_label.dart';
import 'package:hollow/src/core/providers/channel_chat_provider.dart';
import 'package:hollow/src/core/providers/channel_provider.dart';
import 'package:hollow/src/core/providers/composer_insert_provider.dart';
import 'package:hollow/src/core/providers/profile_provider.dart';
import 'package:hollow/src/core/providers/server_provider.dart';
import 'package:hollow/src/rust/api/crdt.dart' as crdt_api;
import 'package:hollow/src/rust/api/network.dart';
import 'package:hollow/src/rust/api/storage.dart' as storage_api;
import 'package:hollow/src/rust/frb_generated.dart';
import 'package:hollow/src/theme/hollow_theme_data.dart';
import 'package:hollow/src/ui/chat/channel_chat_pane.dart';
import 'package:hollow/src/ui/chat/chat_drop_zone.dart';
import 'package:hollow/src/ui/chat/message_text_parser.dart';
import 'package:hollow/src/ui/chat/staged_attachments.dart';
import 'package:hollow/src/ui/components/profile_identity_column.dart';
import 'package:hollow/src/ui/components/hollow_button.dart';
import 'package:hollow/src/ui/components/long_press_message.dart';
import 'package:hollow/src/ui/mobile/mobile_chat_route.dart';

import '../helpers/test_app.dart';
import '../helpers/test_data.dart';

/// Records what leaves; every other call stays pending.
class _Api implements RustLibApi {
  final sent = <(String, MentionList?)>[];
  final edited = <(String, MentionList?)>[];
  final files = <(String, MentionList?)>[];
  bool refuse = false;

  @override
  Future<bool> crateApiNetworkSendFile({
    String? peerId,
    String? serverId,
    String? channelId,
    required String filePath,
    required String messageId,
    required String messageText,
    dynamic vthumb,
    int? overrideWidth,
    int? overrideHeight,
    bool? isVoice,
    dynamic posterBytes,
    String? album,
    MentionList? mentions,
  }) async {
    files.add((messageText, mentions));
    return true;
  }

  @override
  String crateApiNetworkMintChannelMessageId(
          {required String serverId, required String channelId}) =>
      'mid${sent.length}';

  @override
  Future<void> crateApiNetworkSendChannelMessage(
      {required String serverId,
      required String channelId,
      required String text,
      required String messageId,
      String? replyToMid,
      LinkPreviewRef? linkPreview,
      MentionList? mentions}) async {
    if (refuse) throw 'no';
    sent.add((text, mentions));
  }

  @override
  Future<void> crateApiNetworkEditChannelMessage(
      {required String serverId,
      required String channelId,
      required String messageId,
      required String newText,
      MentionList? mentions}) async {
    edited.add((newText, mentions));
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => Completer<Never>().future;
}

class _QuietTray extends FlutterLocalNotificationsPlatform {}

storage_api.UserProfile _profile(String id, String name) =>
    storage_api.UserProfile(
      peerId: id,
      displayName: name,
      status: '',
      aboutMe: '',
      updatedAt: 0,
      twitchUsername: '',
      showcaseBoard: '',
      avatarFrame: '',
      avatarAnim: '',
      bannerAnim: '',
      supportCreds: '',
      nameColor: '',
      background: '',
    );

class _Profiles extends ProfileNotifier {
  @override
  Map<String, storage_api.UserProfile> build() => {
        kFriendPeerId1: _profile(kFriendPeerId1, 'Alex'),
        kFriendPeerId2: _profile(kFriendPeerId2, 'Alex'),
        kFriendPeerId3: _profile(kFriendPeerId3, 'Mia'),
      };

  void rename(String id, String name) =>
      state = {...state, id: _profile(id, name)};
}

var _posts = <ChannelChatMessage>[];

class _Chats extends ChannelChatNotifier {
  @override
  Map<String, List<ChannelChatMessage>> build() =>
      {'$kServerId1:$kChannelId1': _posts};
}

crdt_api.MemberFfi _member(String id) => crdt_api.MemberFfi(
      peerId: id,
      displayName: '',
      role: 'member',
      nickname: '',
      twitchUsername: '',
      labels: const [],
    );

List<(int, int, String)> _people(MentionList? list) =>
    [for (final m in list!.people) (m.place, m.length, m.person)];

void main() {
  final api = _Api();
  setUpAll(() {
    RustLib.initMock(api: api);
    FlutterLocalNotificationsPlatform.instance = _QuietTray();
  });
  setUp(() {
    api.sent.clear();
    api.files.clear();
    api.edited.clear();
    api.refuse = false;
    _posts = [];
  });

  const desktop = ChannelChatPane(
      serverId: kServerId1, channelId: kChannelId1, channelName: 'general');
  const phone = MobileChatRoute(
      serverId: kServerId1, channelId: kChannelId1, channelName: 'general');

  Future<ProviderContainer> pump(
      WidgetTester tester, Widget chat, Size size) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ProviderScope(
      overrides: hollowTestOverrides(extra: [
        selectedServerProvider.overrideWith((_) => kServerId1),
        selectedChannelProvider.overrideWith((_) => kChannelId1),
        channelChatProvider.overrideWith(_Chats.new),
        profileProvider.overrideWith(_Profiles.new),
        serverMembersProvider(kServerId1).overrideWith((_) async => [
              _member(kFriendPeerId1),
              _member(kFriendPeerId2),
              _member(kFriendPeerId3),
            ]),
      ]),
      child: MaterialApp(
          theme: HollowThemeData.dark(), home: Scaffold(body: chat)),
    ));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    return ProviderScope.containerOf(tester.element(find.byWidget(chat)));
  }

  Finder composer() => find.byType(EditableText).last;
  String held(WidgetTester tester) =>
      tester.widget<EditableText>(composer()).controller.text;
  Future<void> send(WidgetTester tester) async {
    await tester.tap(find.bySemanticsLabel(RegExp('^Send')).last);
    await tester.pump();
    await tester.pump();
  }

  // Timers of the toasts, the typing line and the URL debounce.
  Future<void> settle(WidgetTester tester) =>
      tester.pump(const Duration(seconds: 6));

  for (final (name, chat, size) in [
    ('desktop', desktop as Widget, const Size(1280, 800)),
    ('phone', phone as Widget, const Size(400, 800)),
  ]) {
    testWidgets('$name: a picked Alex is the one the message names',
        (tester) async {
      await pump(tester, chat, size);
      await tester.enterText(composer(), '👋 @al');
      await tester.pump();
      expect(find.text('Alex'), findsNWidgets(2));
      await tester.tap(find.text(shortPeerLabel(kFriendPeerId2)));
      await tester.pump();
      expect(held(tester), '👋 @Alex ');
      await tester.enterText(composer(), '👋 @Alex , look');
      await tester.enterText(composer(), 'so 👋 @Alex , look');
      await tester.pump();
      await send(tester);
      expect(find.text('Which Alex?'), findsNothing);
      expect(api.sent.single.$1, 'so 👋 @Alex , look');
      expect(_people(api.sent.single.$2), [(5, 5, kFriendPeerId2)]);
      await settle(tester);
    });

    testWidgets('$name: a typed name two members have asks which one',
        (tester) async {
      await pump(tester, chat, size);
      await tester.enterText(composer(), '@Alex, @Mia and @alex again');
      await tester.pump();
      await send(tester);
      expect(api.sent, isEmpty);
      expect(find.text('Which Alex?'), findsOneWidget);
      expect(held(tester), '@Alex, @Mia and @alex again');
      await tester.tap(find.text(shortPeerLabel(kFriendPeerId1)));
      await tester.pump();
      expect(find.text('Which alex?'), findsOneWidget,
          reason: 'each name is asked about by itself');
      expect(api.sent, isEmpty);
      await tester.tap(find.text('Mention no one'));
      await tester.pump();
      await tester.pump();
      expect(find.text('Which alex?'), findsNothing);
      expect(api.sent.single.$1, '@Alex, @Mia and @alex again');
      // The node adds Mia, whom nobody else can be.
      expect(_people(api.sent.single.$2), [(0, 5, kFriendPeerId1)]);
      expect(held(tester), isEmpty);
      await settle(tester);
    });

    testWidgets('$name: closing the question keeps the message unsent',
        (tester) async {
      await pump(tester, chat, size);
      await tester.enterText(composer(), 'hi @Alex');
      await tester.pump();
      await send(tester);
      expect(find.text('Which Alex?'), findsOneWidget);
      await tester.tap(find.bySemanticsLabel('Back to the message'));
      await tester.pump();
      expect(find.text('Which Alex?'), findsNothing);
      await send(tester);
      expect(find.text('Which Alex?'), findsOneWidget, reason: 'asked again');
      await tester.enterText(composer(), 'hi @Alex and all');
      await tester.pump();
      expect(find.text('Which Alex?'), findsNothing,
          reason: 'the question was about another text');
      expect(api.sent, isEmpty);
      await settle(tester);
    });

    testWidgets('$name: a message that did not send keeps its pick',
        (tester) async {
      await pump(tester, chat, size);
      await tester.enterText(composer(), '@al');
      await tester.pump();
      await tester.tap(find.text(shortPeerLabel(kFriendPeerId2)));
      await tester.pump();
      api.refuse = true;
      await send(tester);
      expect(held(tester), '@Alex');
      api.refuse = false;
      await settle(tester);
      await send(tester);
      expect(_people(api.sent.single.$2), [(0, 5, kFriendPeerId2)]);
      await settle(tester);
    });

    testWidgets('$name: a tag shows who they are now', (tester) async {
      _posts = [
        ChannelChatMessage(
          senderId: kFriendPeerId3,
          text: '👋 @Vitalik and @Mia',
          isMe: false,
          messageId: 'm',
          timestamp: DateTime.utc(2027, 1, 2),
          mentions: const NamedPeople(MentionList(everyone: false, people: [
            MentionRef(place: 2, length: 8, person: kFriendPeerId2),
          ])),
        ),
      ];
      final c = await pump(tester, chat, size);
      List<String> tags() => [
            for (final t in tester.widgetList<MentionText>(
                find.byType(MentionText, skipOffstage: false)))
              t.name,
          ];
      expect(tags(), ['Alex'], reason: 'Mia was not named, whoever typed her');
      (c.read(profileProvider.notifier) as _Profiles)
          .rename(kFriendPeerId2, 'Sasha');
      await tester.pump();
      expect(tags(), ['Sasha']);
      await settle(tester);
    });
  }

  testWidgets('a tag opens that person\'s card', (tester) async {
    _posts = [
      ChannelChatMessage(
        senderId: kFriendPeerId3,
        text: '@Vitalik',
        isMe: false,
        messageId: 'm',
        timestamp: DateTime.utc(2027, 1, 2),
        mentions: const NamedPeople(MentionList(everyone: false, people: [
          MentionRef(place: 0, length: 8, person: kFriendPeerId2),
        ])),
      ),
    ];
    await pump(tester, desktop, const Size(1280, 800));
    await tester.tap(find.byType(MentionText));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(
        tester
            .widget<ProfileIdentityColumn>(find.byType(ProfileIdentityColumn))
            .peerId,
        kFriendPeerId2);
    await settle(tester);
  });

  testWidgets('desktop: a second Enter answers nothing, arrows and Escape do',
      (tester) async {
    await pump(tester, desktop, const Size(1280, 800));
    await tester.tap(composer());
    // Past the name, where no list of suggestions takes the Enter.
    await tester.enterText(composer(), 'hi @Alex, ok');
    await tester.pump();
    Future<void> key(LogicalKeyboardKey k) async {
      await tester.sendKeyEvent(k);
      await tester.pump();
      await tester.pump();
    }

    await key(LogicalKeyboardKey.enter);
    expect(find.text('Which Alex?'), findsOneWidget);
    await key(LogicalKeyboardKey.enter);
    expect(api.sent, isEmpty);
    expect(find.text('Which Alex?'), findsOneWidget);
    await key(LogicalKeyboardKey.escape);
    expect(find.text('Which Alex?'), findsNothing);
    expect(api.sent, isEmpty);
    expect(held(tester), 'hi @Alex, ok');

    await key(LogicalKeyboardKey.enter);
    await key(LogicalKeyboardKey.arrowDown);
    await key(LogicalKeyboardKey.arrowDown);
    await key(LogicalKeyboardKey.enter);
    expect(_people(api.sent.single.$2), [(3, 5, kFriendPeerId2)]);
    await settle(tester);
  });

  testWidgets('desktop: a file asks about the name in its caption',
      (tester) async {
    final dir = Directory.systemTemp.createTempSync('mention_choice');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/notes.txt')..writeAsStringSync('words');
    await pump(tester, desktop, const Size(1280, 800));
    await tester.enterText(composer(), 'for @Alex.');
    await tester.runAsync(() async => await tester
            .widget<ChatDropZone>(find.byType(ChatDropZone))
            .onFilesDropped([StagedAttachment.fromPath(file.path)]));
    await tester.pump();
    await send(tester);
    expect(find.text('Which Alex?'), findsOneWidget);
    await tester.tap(find.text(shortPeerLabel(kFriendPeerId2)));
    for (var i = 0; i < 20 && api.files.isEmpty; i++) {
      await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 20)));
      await tester.pump();
    }
    expect(api.files.single.$1, 'for @Alex.');
    expect(_people(api.files.single.$2), [(4, 5, kFriendPeerId2)]);
    await settle(tester);
  });

  testWidgets('a question about another text closes, whoever changed it',
      (tester) async {
    final c = await pump(tester, desktop, const Size(1280, 800));
    await tester.enterText(composer(), 'hi @Alex.');
    await tester.pump();
    await send(tester);
    expect(find.text('Which Alex?'), findsOneWidget);
    c.read(composerInsertProvider.notifier).request(
        ComposerInsert.channelScope(kServerId1, kChannelId1), '@Mia ',
        person: kFriendPeerId3);
    await tester.pump();
    await tester.pump();
    expect(find.text('Which Alex?'), findsNothing);
    await settle(tester);
  });

  testWidgets('"Mention" from a person\'s menu is a pick of that person',
      (tester) async {
    final c = await pump(tester, desktop, const Size(1280, 800));
    await tester.enterText(composer(), 'hey');
    c.read(composerInsertProvider.notifier).request(
        ComposerInsert.channelScope(kServerId1, kChannelId1), '@Alex ',
        person: kFriendPeerId2);
    await tester.pump();
    expect(held(tester), 'hey @Alex ');
    await send(tester);
    expect(_people(api.sent.single.$2), [(4, 5, kFriendPeerId2)]);
    await settle(tester);
  });

  for (final (name, chat, size) in [
    ('desktop', desktop as Widget, const Size(1280, 800)),
    ('phone', phone as Widget, const Size(400, 800)),
  ]) {
    testWidgets('$name: an edit keeps whom the post named', (tester) async {
      _posts = [
        ChannelChatMessage(
          senderId: kLocalPeerId,
          text: 'hey @Alex',
          isMe: true,
          messageId: 'mine',
          timestamp: DateTime.utc(2027, 1, 2),
          mentions: const NamedPeople(MentionList(everyone: false, people: [
            MentionRef(place: 4, length: 5, person: kFriendPeerId2),
          ])),
        ),
      ];
      await pump(tester, chat, size);
      if (name == 'phone') {
        tester.widget<LongPressMessage>(find.byType(LongPressMessage)).onLongPress();
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.tap(find.text('Edit message'));
      } else {
        await tester.tap(composer());
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
      }
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.enterText(
          find.byWidgetPredicate(
              (w) => w is EditableText && w.controller.text == 'hey @Alex'),
          'oh hey @Alex!');
      if (name == 'phone') {
        // The list behind the composer does not scroll in this small world.
        tester.widget<HollowButton>(find.ancestor(of: find.text('Save'), matching: find.byType(HollowButton))).onPressed!();
      } else {
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      }
      await tester.pump();
      expect(api.edited.single.$1, 'oh hey @Alex!');
      expect(_people(api.edited.single.$2), [(7, 5, kFriendPeerId2)]);
      await settle(tester);
    });
  }
}
