import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:hollow/src/core/mention_picks.dart';
import 'package:hollow/src/core/peer_id_label.dart';
import 'package:hollow/src/core/providers/identity_provider.dart';
import 'package:hollow/src/core/providers/profile_provider.dart';
import 'package:hollow/src/core/providers/server_provider.dart';
import 'package:hollow/src/rust/api/network.dart' show MentionList;
import 'package:hollow/src/theme/hollow_shadows.dart';
import 'package:hollow/src/theme/hollow_spacing.dart';
import 'package:hollow/src/theme/hollow_theme.dart';
import 'package:hollow/src/theme/hollow_typography.dart';
import 'package:hollow/src/ui/chat/emote_composer.dart';
import 'package:hollow/src/ui/components/hollow_avatar.dart';
import 'package:hollow/src/ui/components/hollow_icon_button.dart';
import 'package:hollow/src/ui/components/hollow_pressable.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';

/// A row of the mention list: a member, @everyone, or no one at all.
@immutable
class MentionCandidate {
  /// The member's master; empty for the other two.
  final String peerId;
  final String displayName;

  /// What picking it writes: [displayName] may be our private nickname.
  final String sentName;
  final String? subtitle;

  const MentionCandidate({
    required this.peerId,
    required this.displayName,
    required this.sentName,
    this.subtitle,
  });

  static const everyone = MentionCandidate(
    peerId: '',
    displayName: 'everyone',
    sentName: 'everyone',
    subtitle: 'Notify all members',
  );

  static const nobody = MentionCandidate(
    peerId: MentionPicks.nobody,
    displayName: 'Mention no one',
    sentName: '',
  );

  MentionCandidate _with(String? subtitle) => MentionCandidate(
      peerId: peerId,
      displayName: displayName,
      sentName: sentName,
      subtitle: subtitle);
}

/// Server members any of whose names begins with [query] (lower case), @everyone first.
List<MentionCandidate> mentionCandidates(
    WidgetRef ref, String serverId, String query) {
  bool begins(String name) =>
      name.isNotEmpty && name.toLowerCase().startsWith(query);
  final members = ref.read(serverMembersProvider(serverId)).valueOrNull;
  final profiles = ref.read(profileProvider);
  final nicknames = ref.read(serverNicknamesProvider(serverId));
  return [
    if ('everyone'.startsWith(query)) MentionCandidate.everyone,
    ..._toldApart([
      for (final m in members ?? const [])
        if (_candidateOf(ref, serverId, m.peerId) case final c
            when query.isEmpty ||
                begins(c.displayName) ||
                begins(nicknames[m.peerId] ?? '') ||
                begins(profiles[m.peerId]?.displayName ?? '')) c,
    ]),
  ];
}

MentionCandidate _candidateOf(WidgetRef ref, String serverId, String person) {
  final profile = ref.read(profileProvider)[person];
  final nickname = ref.read(serverNicknamesProvider(serverId))[person] ?? '';
  final shown = serverDisplayNameForPeer(profile, person, nickname: nickname);
  final known = profile?.displayName ?? '';
  return MentionCandidate(
    peerId: person,
    displayName: shown,
    sentName: publicNameForPeer(profile, person, nickname: nickname),
    subtitle: known.isEmpty || known == shown ? null : known,
  );
}

/// Two rows that would read the same get the short id as their second line.
List<MentionCandidate> _toldApart(List<MentionCandidate> people) {
  String look(MentionCandidate c) =>
      '${c.displayName}\n${c.subtitle ?? ''}'.toLowerCase();
  final seen = <String, int>{};
  for (final c in people) {
    seen.update(look(c), (n) => n + 1, ifAbsent: () => 1);
  }
  return [
    for (final c in people)
      seen[look(c)]! > 1 ? c._with(shortPeerLabel(c.peerId)) : c,
  ];
}

/// "Which Alex?": a name in the composer several members have, and the send waiting for
/// the answer.
class MentionAsk {
  /// The composer's text, which the answer is about.
  final String text;
  final UnclearMention at;
  final List<MentionCandidate> people;
  final VoidCallback _send;

  const MentionAsk._(this.text, this.at, this.people, this._send);

  String get title => 'Which ${text.substring(at.start + 1, at.end)}?';
}

/// A channel composer that remembers whom its tags mean, and asks before sending a name
/// several members have.
mixin MentionComposer<T extends ConsumerStatefulWidget> on ConsumerState<T> {
  EmoteComposerController get draftComposer;

  /// The server whose members can be mentioned; null in a DM and a meeting.
  String? get mentionServerId;

  /// Draws [mentionAsk] as the mention list.
  void showMentionAsk(MentionAsk ask);

  /// Closes the mention list, and with it a question nobody answered.
  void dismissMentions();

  MentionAsk? mentionAsk;
  final _picks = MentionPicks();

  @override
  void initState() {
    super.initState();
    draftComposer.addListener(_follow);
    final serverId = mentionServerId;
    // Kept ready: a question can only be asked about names already read.
    if (serverId != null) {
      ref.listenManual(serverMemberNamesProvider(serverId), (_, _) {});
    }
  }

  void _follow() {
    _picks.follow(draftComposer.text);
    final ask = mentionAsk;
    if (ask != null && ask.text != draftComposer.text) dismissMentions();
  }

  /// The composer now holds a tag of [person] from [start] to [end].
  void pickMention(int start, int end, String person) =>
      _picks.add(draftComposer.text, start, end, person);

  /// Whom [sent], the composer's text as it leaves, names.
  MentionList? mentionsIn(String sent) {
    if (mentionServerId == null) return null;
    _picks.follow(draftComposer.text);
    return mentionListOf(sent, _picks.inSent(sent));
  }

  /// [sent] did not go out and is back in the composer.
  void restoreMentions(String sent, MentionList? mentions) {
    if (mentions == null) return;
    _picks.restore(draftComposer.text, sent, namedSpans(sent, mentions));
  }

  /// True when the composer holds a name several members have: the list asks which, and
  /// [send] runs once that is answered. Changing the text calls it off.
  bool askWhichMember(VoidCallback send) {
    final serverId = mentionServerId;
    if (serverId == null) return false;
    final names = ref.read(serverMemberNamesProvider(serverId));
    _picks.follow(draftComposer.text);
    final unclear = names == null ? null : _picks.unclear(names);
    if (unclear == null) return false;
    final me = ref.read(identityProvider).peerId;
    final ask = MentionAsk._(draftComposer.text, unclear, [
      for (final c in _toldApart([
        for (final p in unclear.people) _candidateOf(ref, serverId, p),
      ]))
        c.peerId == me ? c._with('You') : c,
      MentionCandidate.nobody,
    ], send);
    mentionAsk = ask;
    showMentionAsk(ask);
    return true;
  }

  void answerMentionAsk(MentionCandidate answer) {
    final ask = mentionAsk;
    if (ask == null) return;
    dismissMentions();
    pickMention(ask.at.start, ask.at.end, answer.peerId);
    ask._send();
  }
}

/// The list above a composer: whom a tag being typed may mean, or with [ask] whom the
/// name in a finished message means.
class MentionListPanel extends StatelessWidget {
  final List<MentionCandidate> candidates;
  final int? selected;
  final ValueChanged<MentionCandidate> onPick;
  final MentionAsk? ask;
  final VoidCallback onClose;
  final bool touch;

  const MentionListPanel({
    super.key,
    required this.candidates,
    required this.onPick,
    required this.onClose,
    this.selected,
    this.ask,
    this.touch = false,
  });

  @override
  Widget build(BuildContext context) {
    final hollow = HollowTheme.of(context);
    final ask = this.ask;
    return DefaultTextStyle(
      style: HollowTypography.body.copyWith(color: hollow.textPrimary),
      child: Container(
        constraints: BoxConstraints(
            maxHeight: ask != null ? 280 : (touch ? 200 : 220)),
        decoration: BoxDecoration(
          color: hollow.overlay,
          borderRadius: BorderRadius.circular(hollow.radiusMd),
          border: Border.all(color: hollow.border),
          boxShadow: HollowShadows.float,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (ask != null) _question(hollow, ask),
            Flexible(
              // One inset on every side and no scrollbar gutter, so a row's
              // fill keeps the same gap all round, as in a menu.
              child: ScrollConfiguration(
                behavior:
                    ScrollConfiguration.of(context).copyWith(scrollbars: false),
                child: ListView.builder(
                  shrinkWrap: true,
                  padding: EdgeInsets.fromLTRB(
                      HollowSpacing.xs,
                      ask == null ? HollowSpacing.xs : 0,
                      HollowSpacing.xs,
                      HollowSpacing.xs),
                  itemCount: candidates.length,
                  itemBuilder: (_, i) => _row(hollow, candidates[i],
                      selected: i == selected),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _question(HollowTheme hollow, MentionAsk ask) => Padding(
        padding: const EdgeInsets.only(
            left: HollowSpacing.md, top: HollowSpacing.xs, right: HollowSpacing.xs),
        child: Row(
          children: [
            Expanded(
              child: Semantics(
                header: true,
                child: Text(
                  ask.title,
                  style: HollowTypography.label
                      .copyWith(color: hollow.textSecondary),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
            HollowIconButton(
              icon: LucideIcons.x,
              label: 'Back to the message',
              size: touch ? 44 : 32,
              onPressed: onClose,
            ),
          ],
        ),
      );

  Widget _row(HollowTheme hollow, MentionCandidate c, {required bool selected}) {
    final size = touch ? 26.0 : 24.0;
    final subtitle = c.subtitle;
    return HollowPressable(
      onTap: () => onPick(c),
      borderRadius: BorderRadius.circular(hollow.radiusXs),
      backgroundColor:
          selected ? hollow.accent.withValues(alpha: 0.15) : null,
      padding: EdgeInsets.symmetric(
        horizontal: HollowSpacing.sm,
        vertical: touch ? HollowSpacing.sm : HollowSpacing.xs,
      ),
      child: Row(
        children: [
          if (c.peerId.isNotEmpty)
            HollowAvatar(peerId: c.peerId, size: size)
          else
            Container(
              width: size,
              height: size,
              decoration: identical(c, MentionCandidate.nobody)
                  ? hollow.avatarDisc(size, hollow.hover)
                  : hollow.avatarDisc(
                      size, hollow.accent.withValues(alpha: 0.2)),
              child: identical(c, MentionCandidate.nobody)
                  ? Icon(LucideIcons.bellOff,
                      size: 14, color: hollow.textSecondary)
                  : Icon(LucideIcons.atSign, size: 14, color: hollow.accent),
            ),
          const SizedBox(width: HollowSpacing.sm),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  c.displayName,
                  style: HollowTypography.bodySmall.copyWith(
                    color: hollow.textPrimary,
                    fontWeight: FontWeight.w600,
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                if (subtitle != null)
                  Text(
                    subtitle,
                    style: HollowTypography.caption
                        .copyWith(color: hollow.textSecondary),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
