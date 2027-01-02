/// Mentions by person: which place of a text names whom. Rust counts places in
/// characters (Unicode scalar values), Dart in UTF-16 units, so "👋 @Ann" has its
/// '@' at 2 there and at 3 here. Everything that crosses goes through [mentionListOf]
/// and [namedSpans], both held to `test/imprint_vectors.json`.
library;

import 'package:flutter/foundation.dart';
import 'package:hollow/src/core/mention_names.dart';
import 'package:hollow/src/rust/api/network.dart' show MentionList, MentionRef;

/// A tag in a Dart string, its '@' included, and the master it names.
typedef NamedSpan = ({int start, int end, String person});

/// Whom a post names, compared by value: a [MentionList] compares its people by
/// identity.
@immutable
class NamedPeople {
  final MentionList list;

  const NamedPeople(this.list);

  static NamedPeople? of(MentionList? list) =>
      list == null ? null : NamedPeople(list);

  @override
  bool operator ==(Object other) =>
      other is NamedPeople &&
      other.list.everyone == list.everyone &&
      listEquals(other.list.people, list.people);

  @override
  int get hashCode => Object.hash(list.everyone, Object.hashAll(list.people));
}

/// The tags inside one piece of a post, for the parser, which reads bold and italic
/// text as pieces of their own.
@immutable
class NamedSpans {
  final bool everyone;
  final List<NamedSpan> _spans;

  NamedSpans(String text, MentionList list)
      : this._(list.everyone, namedSpans(text, list));

  const NamedSpans._(this.everyone, this._spans);

  NamedSpan? startingAt(int at) =>
      _spans.where((s) => s.start == at).firstOrNull;

  /// Those whole in the piece from [from] to [to], placed as that piece counts.
  NamedSpans within(int from, int to) => NamedSpans._(everyone, [
        for (final s in _spans)
          if (s.start >= from && s.end <= to)
            (start: s.start - from, end: s.end - from, person: s.person),
      ]);

  @override
  bool operator ==(Object other) =>
      other is NamedSpans &&
      other.everyone == everyone &&
      listEquals(other._spans, _spans);

  @override
  int get hashCode => Object.hash(everyone, Object.hashAll(_spans));
}

int _characters(String text, int from, int to) =>
    text.substring(from, to).runes.length;

/// More than an imprint holds (`MAX_MENTIONS`); one over voids the whole list.
const kMaxMentions = 50;

/// [spans] of [text] as Rust reads them, the first [kMaxMentions].
MentionList mentionListOf(String text, Iterable<NamedSpan> spans) {
  final rising = spans.toList()..sort((a, b) => a.start.compareTo(b.start));
  return MentionList(
    everyone: text.contains('@everyone'),
    people: [
      for (final s in rising.take(kMaxMentions))
        MentionRef(
          place: _characters(text, 0, s.start),
          length: _characters(text, s.start, s.end),
          person: s.person,
        ),
    ],
  );
}

/// The tags [list] says [text] holds, in rising order. Rust judged the list
/// against these words; a place that still does not fit is left out.
List<NamedSpan> namedSpans(String text, MentionList list) {
  final spans = <NamedSpan>[];
  var unit = 0, place = 0;
  void walkTo(int target) {
    while (place < target && unit < text.length) {
      final pair = unit + 1 < text.length &&
          text.codeUnitAt(unit) & 0xFC00 == 0xD800 &&
          text.codeUnitAt(unit + 1) & 0xFC00 == 0xDC00;
      unit += pair ? 2 : 1;
      place++;
    }
  }

  for (final m in list.people) {
    if (m.place < place) continue;
    walkTo(m.place);
    final start = unit;
    if (start >= text.length || text[start] != '@') continue;
    walkTo(m.place + m.length);
    if (place != m.place + m.length) break;
    spans.add((start: start, end: unit, person: m.person));
  }
  return spans;
}

/// A name several members share, standing at an '@' nobody was picked for.
typedef UnclearMention = ({int start, int end, List<String> people});

/// The first of them in [text], with [picked] as far as it is known.
UnclearMention? firstUnclear(
    String text, MemberNames names, List<NamedSpan> picked) {
  for (var at = text.indexOf('@'); at >= 0; at = text.indexOf('@', at + 1)) {
    if (text.startsWith('@everyone', at)) continue;
    if (picked.any((p) => p.start <= at && at < p.end)) continue;
    final found = names.mentionAt(text, at);
    if (found != null && found.people.length > 1) {
      return (start: at, end: found.end, people: found.people);
    }
  }
  return null;
}

/// Where [spans] of [from] stand in [to], the same words with their emotes written out
/// or folded up: that adds and drops no '@', so each is found by which '@' it is.
List<NamedSpan> _carried(String from, List<NamedSpan> spans, String to) {
  final ats = [
    for (var at = to.indexOf('@'); at >= 0; at = to.indexOf('@', at + 1)) at,
  ];
  final carried = <NamedSpan>[];
  for (final s in spans) {
    final nth = '@'.allMatches(from.substring(0, s.start)).length;
    final word = from.substring(s.start, s.end);
    if (nth >= ats.length || !to.startsWith(word, ats[nth])) continue;
    final end = ats[nth] + word.length;
    if (goesOnInWord(to, end)) continue;
    carried.add((start: ats[nth], end: end, person: s.person));
  }
  return carried;
}

/// Whom a post of [old] and [list] names once it is edited to [now]. An editor hands
/// over its last text only, so tags are told apart by their order, or where an '@' came
/// or went, by what lies outside the change.
List<NamedSpan> spansAfterEdit(String old, MentionList? list, String now) {
  if (list == null) return const [];
  final spans = namedSpans(old, list);
  if ('@'.allMatches(old).length == '@'.allMatches(now).length) {
    return _carried(old, spans, now);
  }
  final picks = MentionPicks()
    .._text = old
    .._picks = spans
    ..follow(now);
  return picks.inSent(now);
}

/// Whom the author picked in a composer, kept while the text around it changes.
class MentionPicks {
  /// The person of a name the author said is meant for no one.
  static const nobody = '';

  String _text = '';
  List<NamedSpan> _picks = [];

  /// The composer holds [text] now. A pick whose own word was touched is gone, and so
  /// is one where a change can be read two ways: of "@Alex @Alex" one "@Alex" is left,
  /// and nothing says which.
  void follow(String text) {
    if (text == _text) return;
    final shorter = text.length < _text.length ? text.length : _text.length;
    var head = 0;
    while (head < shorter && text.codeUnitAt(head) == _text.codeUnitAt(head)) {
      head++;
    }
    var tail = 0;
    while (tail < shorter &&
        text.codeUnitAt(text.length - 1 - tail) ==
            _text.codeUnitAt(_text.length - 1 - tail)) {
      tail++;
    }
    final shift = text.length - _text.length;
    List<NamedSpan> outside(int head, int tail) => [
          for (final p in _picks)
            if (p.end <= head)
              p
            else if (p.start >= _text.length - tail)
              (start: p.start + shift, end: p.end + shift, person: p.person),
        ];
    final later = outside(head, tail.clamp(0, shorter - head));
    final earlier = outside(head.clamp(0, shorter - tail), tail);
    _picks = [
      for (final p in later)
        if (!earlier.any((e) =>
            e.person != p.person && e.start < p.end && p.start < e.end)) p,
    ];
    _text = text;
  }

  /// [person] was picked for the tag at [start] of [text], which the composer
  /// holds from now on.
  void add(String text, int start, int end, String person) {
    follow(text);
    _picks = [
      for (final p in _picks)
        if (p.end <= start || p.start >= end) p,
      (start: start, end: end, person: person),
    ];
  }

  /// A post that failed to send is back in the composer as [text]: [spans] of [sent]
  /// were its picks.
  void restore(String text, String sent, List<NamedSpan> spans) {
    _text = text;
    _picks = _carried(sent, spans, text);
  }

  /// The people picked in [sent], the composer's text trimmed and with its emotes
  /// written out.
  List<NamedSpan> inSent(String sent) => [
        for (final s in _carried(_text, _picks, sent))
          if (s.person != nobody) s,
      ];

  /// The first name in the composer that several people have and nobody was picked for.
  UnclearMention? unclear(MemberNames names) =>
      firstUnclear(_text, names, _carried(_text, _picks, _text));
}
