// Mentions by person as pictures: the suggestions of two members with one name, the
// question at sending, and the tag in the post. Output: $HOLLOW_SHOT_DIR.
import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_local_notifications_platform_interface/flutter_local_notifications_platform_interface.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hollow/src/core/mention_picks.dart';
import 'package:hollow/src/core/models/channel_chat_message.dart';
import 'package:hollow/src/core/providers/channel_chat_provider.dart';
import 'package:hollow/src/core/providers/channel_provider.dart';
import 'package:hollow/src/core/providers/profile_provider.dart';
import 'package:hollow/src/core/providers/server_provider.dart';
import 'package:hollow/src/rust/api/crdt.dart' as crdt_api;
import 'package:hollow/src/rust/api/network.dart';
import 'package:hollow/src/rust/api/storage.dart' as storage_api;
import 'package:hollow/src/rust/frb_generated.dart';
import 'package:hollow/src/theme/hollow_theme_data.dart';
import 'package:hollow/src/ui/chat/channel_chat_pane.dart';
import 'package:hollow/src/ui/chat/message_text_parser.dart';
import 'package:hollow/src/ui/mobile/mobile_chat_route.dart';

import '../helpers/app_fonts.dart';
import '../helpers/test_app.dart';
import '../helpers/test_data.dart';

const _alex1 = '12D3KooWLbph9wpvFH9scJ7QQ4fEZrvKtHWWpUKV97fK11f7k75y';
const _alex2 = '12D3KooWNFk1ohoBPX1neeeR2PctJHHuYQ7N8FgzcL56yy5QZPhs';
const _mia = '12D3KooWQYhTNQdmr3ArTeUHRYzFg94BKyTkoWBDWez9kSCVe2Xo';

class _Api implements RustLibApi {
  @override
  dynamic noSuchMethod(Invocation invocation) => Completer<Never>().future;
}

class _QuietTray extends FlutterLocalNotificationsPlatform {}

class _Profiles extends ProfileNotifier {
  @override
  Map<String, storage_api.UserProfile> build() => {
        for (final (id, name) in [(_alex1, 'Alex'), (_alex2, 'Alex'), (_mia, 'Mia')])
          id: storage_api.UserProfile(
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
          ),
      };
}

class _Chats extends ChannelChatNotifier {
  @override
  Map<String, List<ChannelChatMessage>> build() => {
        '$kServerId1:$kChannelId1': [
          ChannelChatMessage(
            senderId: _mia,
            text: 'I asked @Alex about the venue, she has the keys.',
            isMe: false,
            messageId: 'a',
            timestamp: DateTime(2027, 1, 2, 12),
            mentions: const NamedPeople(MentionList(everyone: false, people: [
              MentionRef(place: 8, length: 5, person: _alex1),
            ])),
          ),
          ChannelChatMessage(
            senderId: _alex2,
            text: 'Good, then @Mia can open at six.',
            isMe: false,
            messageId: 'b',
            timestamp: DateTime(2027, 1, 2, 12, 1),
          ),
        ],
      };
}

void main() {
  const shotKey = Key('shot');
  final outDir =
      Platform.environment['HOLLOW_SHOT_DIR'] ?? 'build/ui_screenshots';

  setUpAll(() async {
    await loadAppFonts();
    RustLib.initMock(api: _Api());
    FlutterLocalNotificationsPlatform.instance = _QuietTray();
  });

  Future<void> shoot(WidgetTester tester, String name) async {
    final boundary =
        tester.renderObject<RenderRepaintBoundary>(find.byKey(shotKey));
    await tester.runAsync(() async {
      final image = await boundary.toImage(pixelRatio: 2);
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      image.dispose();
      File('$outDir/$name.png')
        ..parent.createSync(recursive: true)
        ..writeAsBytesSync(data!.buffer.asUint8List());
    });
  }

  for (final (form, chat, size) in [
    (
      'desktop',
      const ChannelChatPane(
          serverId: kServerId1,
          channelId: kChannelId1,
          channelName: 'general') as Widget,
      const Size(800, 480)
    ),
    (
      'phone',
      const MobileChatRoute(
          serverId: kServerId1,
          channelId: kChannelId1,
          channelName: 'general') as Widget,
      const Size(375, 480)
    ),
  ]) {
    for (final (look, theme) in [
      ('dark', HollowThemeData.dark()),
      ('light', HollowThemeData.light()),
    ]) {
      testWidgets('$form $look', (tester) async {
        debugTouchFormOverride = form == 'phone';
        addTearDown(() => debugTouchFormOverride = null);
        tester.view.physicalSize = size;
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);
        await tester.pumpWidget(RepaintBoundary(
          key: shotKey,
          child: ProviderScope(
            overrides: hollowTestOverrides(extra: [
              selectedServerProvider.overrideWith((_) => kServerId1),
              selectedChannelProvider.overrideWith((_) => kChannelId1),
              channelChatProvider.overrideWith(_Chats.new),
              profileProvider.overrideWith(_Profiles.new),
              serverMembersProvider(kServerId1).overrideWith((_) async => [
                    for (final id in [_alex1, _alex2, _mia])
                      crdt_api.MemberFfi(
                        peerId: id,
                        displayName: '',
                        role: 'member',
                        nickname: '',
                        twitchUsername: '',
                        labels: const [],
                      ),
                  ]),
            ]),
            child: MaterialApp(
                debugShowCheckedModeBanner: false,
                theme: theme,
                home: Scaffold(body: chat)),
          ),
        ));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        final composer = find.byType(EditableText).last;
        await tester.enterText(composer, 'Ask @al');
        await tester.pump();
        await shoot(tester, 'mention_${form}_${look}_1_list');
        await tester.enterText(composer, 'Ask @Alex, or @Mia');
        await tester.pump();
        await tester.tap(find.bySemanticsLabel(RegExp('^Send')).last);
        await tester.pump();
        await tester.pump();
        await shoot(tester, 'mention_${form}_${look}_2_send');
        await tester.pump(const Duration(seconds: 6));
      });
    }
  }
}
