// Whom a post names follows it from the node's events into the chat and back to the
// node's verdict. An edit that brings no list leaves none of other words behind.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hollow/src/core/mention_picks.dart';
import 'package:hollow/src/core/models/channel_chat_message.dart';
import 'package:hollow/src/core/providers/channel_chat_provider.dart';
import 'package:hollow/src/core/providers/channel_peek_provider.dart';
import 'package:hollow/src/core/providers/event_provider.dart';
import 'package:hollow/src/core/providers/post_mentions_provider.dart';
import 'package:hollow/src/core/providers/system_notification_provider.dart';
import 'package:hollow/src/rust/api/network.dart';
import 'package:hollow/src/rust/api/storage.dart' as storage_api;
import 'package:hollow/src/rust/frb_generated.dart';

import 'helpers/test_app.dart';
import 'helpers/test_data.dart';

class _Api implements RustLibApi {
  final judged = <storage_api.ShownPost>[];

  @override
  Future<List<bool>> crateApiStoragePostsMentionMe(
      {required String serverId,
      required String localMaster,
      required List<storage_api.ShownPost> posts}) async {
    judged.addAll(posts);
    return [for (final _ in posts) false];
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => Completer<Never>().future;
}

class _Notes extends SystemNotificationNotifier {
  @override
  Future<void> notifyChannel({
    required String serverId,
    required String channelId,
    required String fromPeerId,
    required String text,
    required bool isMention,
    String? channelName,
    String? messageId,
    bool outOfSight = false,
  }) async {}
}

MentionList _list(String person) => MentionList(
    everyone: false, people: [MentionRef(place: 0, length: 5, person: person)]);

void main() {
  final api = _Api();
  setUpAll(() => RustLib.initMock(api: api));
  const key = '$kServerId1:$kChannelId1';

  Future<ProviderContainer> pump(WidgetTester tester) async {
    await tester.pumpWidget(ProviderScope(
      overrides: hollowTestOverrides(extra: [
        channelChatProvider.overrideWith(ChannelChatNotifier.new),
        systemNotificationProvider.overrideWith(_Notes.new),
      ]),
      child: const MaterialApp(home: SizedBox()),
    ));
    return ProviderScope.containerOf(tester.element(find.byType(SizedBox)));
  }

  testWidgets('a post, its edits and our own post carry their lists',
      (tester) async {
    final c = await pump(tester);
    final events = c.read(eventStreamProvider.notifier);
    ChannelChatMessage row(String mid) =>
        c.read(channelChatProvider)[key]!.singleWhere((m) => m.messageId == mid);

    events.debugDispatch(NetworkEvent.channelMessageReceived(
        serverId: kServerId1,
        channelId: kChannelId1,
        fromPeer: kFriendPeerId3,
        text: '@Alex',
        timestamp: 1,
        messageId: 'm',
        replyToMid: '',
        mentionsMe: false,
        mentions: _list('a1'),
        duplicate: false,
        isOwn: false));
    expect(row('m').mentions, NamedPeople(_list('a1')));

    c.read(postMentionsProvider(kServerId1).notifier).judge([row('m')]);
    await tester.pump();
    expect(api.judged.single.mentions!.people.single.person, 'a1');

    void edit(String text, int at, MentionList? mentions) =>
        events.debugDispatch(NetworkEvent.channelMessageEdited(
            serverId: kServerId1,
            channelId: kChannelId1,
            messageId: 'm',
            newText: text,
            editedAt: at,
            mentions: mentions));
    edit('@Alex!', 2, _list('a2'));
    expect(row('m').mentions, NamedPeople(_list('a2')));
    edit('@Alex?', 3, null);
    expect((row('m').text, row('m').mentions), ('@Alex?', null));

    c.read(channelChatProvider.notifier).state = {
      key: [
        ChannelChatMessage(
            senderId: kLocalPeerId, text: '@Alex', isMe: true, messageId: 'own'),
      ],
    };
    events.debugDispatch(NetworkEvent.channelMessageSent(
        serverId: kServerId1,
        channelId: kChannelId1,
        messageId: 'own',
        timestamp: 4,
        mentions: _list('a1')));
    expect(row('own').mentions, NamedPeople(_list('a1')));
    await tester.pump(const Duration(seconds: 2));
  });

  testWidgets('a row shown from another member\'s copy does as well',
      (tester) async {
    final c = await pump(tester);
    final peek = c.read(channelPeekProvider.notifier)
      ..paneOpened(kServerId1, kChannelId1);
    peek.state = {
      key: ChannelPeek(rows: [
        ChannelChatMessage(
            senderId: kFriendPeerId3,
            text: '@Alex',
            isMe: false,
            messageId: 'p',
            mentions: NamedPeople(_list('a1'))),
      ]),
    };
    ChannelChatMessage row() => c.read(channelPeekProvider)[key]!.rows.single;
    void change(String text, int at, MentionList? mentions) => c
        .read(eventStreamProvider.notifier)
        .debugDispatch(NetworkEvent.channelPeekedChanged(
            serverId: kServerId1,
            channelId: kChannelId1,
            messageId: 'p',
            newText: text,
            editedAt: at,
            mentions: mentions));
    change('@Alex!', 2, _list('a2'));
    expect(row().mentions, NamedPeople(_list('a2')));
    change('@Alex?', 3, null);
    expect((row().text, row().mentions), ('@Alex?', null));
  });
}
