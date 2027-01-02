/// Which "@name" in a post names a member, for the tag drawn inside the text.
/// The same rule as `node/mentions.rs`, which decides the highlight and the
/// notifications: whole names, any case, the longest member name wins. Both
/// are tested against `test/mention_vectors.json`.
library;

import 'package:flutter/foundation.dart';

/// Every name a server's members go by for everyone. Built once per member
/// list; asking it costs a search by prefix, never a walk over the members.
@immutable
class MemberNames {
  /// Folded, sorted by code unit, without duplicates.
  final List<String> _names;

  /// Who goes by each of [_names], sorted ids; empty without [MemberNames.held].
  final List<List<String>> _holders;
  final int _longest;

  @override
  final int hashCode;

  factory MemberNames(Iterable<String> names) {
    final folded = {
      for (final n in names)
        if (n.trim() case final t when t.isNotEmpty) _fold(t).text,
    }.toList()
      ..sort();
    return MemberNames._(folded, [for (final _ in folded) const []]);
  }

  /// The names of each person, by master id.
  factory MemberNames.held(Map<String, Iterable<String>> byPerson) {
    final holders = <String, Set<String>>{};
    byPerson.forEach((person, names) {
      for (final n in names) {
        if (n.trim() case final t when t.isNotEmpty) {
          holders.putIfAbsent(_fold(t).text, () => {}).add(person);
        }
      }
    });
    final folded = holders.keys.toList()..sort();
    return MemberNames._(
        folded, [for (final n in folded) holders[n]!.toList()..sort()]);
  }

  MemberNames._(this._names, this._holders)
      : _longest =
            _names.fold(0, (most, n) => n.length > most ? n.length : most),
        hashCode = Object.hash(
            Object.hashAll(_names), Object.hashAll(_holders.expand((h) => h)));

  @override
  bool operator ==(Object other) =>
      other is MemberNames &&
      other.hashCode == hashCode &&
      listEquals(other._names, _names) &&
      _sameHolders(other._holders);

  bool _sameHolders(List<List<String>> others) {
    for (var i = 0; i < _holders.length; i++) {
      if (!listEquals(_holders[i], others[i])) return false;
    }
    return true;
  }

  /// Where the mention beginning with the '@' at [at] ends in [text], or null
  /// when that '@' names nobody.
  int? mentionEnd(String text, int at) => mentionAt(text, at)?.end;

  /// The same, and who goes by that name.
  ({int end, List<String> people})? mentionAt(String text, int at) {
    if (_names.isEmpty || (at > 0 && _inWord(_charBefore(text, at)))) {
      return null;
    }
    // One character past the longest name, to see whether it ends there.
    final (text: rest, :ends) = _fold(text, at + 1, _longest + 2);
    var head = rest;
    while (head.isNotEmpty) {
      // Every name [head] begins with sorts at or before it, and begins
      // [name] too.
      final found = _atOrBefore(head);
      if (found == null) return null;
      final name = _names[found];
      var shared = 0;
      while (shared < name.length &&
          shared < head.length &&
          name.codeUnitAt(shared) == head.codeUnitAt(shared)) {
        shared++;
      }
      if (shared < name.length) {
        head = head.substring(0, shared);
        continue;
      }
      if (shared == rest.length || !_inWord(_charAt(rest, shared))) {
        return (end: ends[shared - 1], people: _holders[found]);
      }
      head = head.substring(0, shared - 1);
    }
    return null;
  }

  int? _atOrBefore(String head) {
    var lo = 0, hi = _names.length;
    while (lo < hi) {
      final mid = (lo + hi) >> 1;
      if (_names[mid].compareTo(head) <= 0) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo == 0 ? null : lo - 1;
  }
}

final _wordChar = RegExp(r'[\p{Alphabetic}\p{N}_]', unicode: true);

bool _inWord(String char) => _wordChar.hasMatch(char);

/// Whether a name ending at [end] is cut off inside a longer word.
bool goesOnInWord(String text, int end) =>
    end < text.length && _inWord(_charAt(text, end));

bool _isLowSurrogate(int unit) => unit & 0xFC00 == 0xDC00;

String _charAt(String s, int i) =>
    i + 1 < s.length && _isLowSurrogate(s.codeUnitAt(i + 1))
        ? s.substring(i, i + 2)
        : s[i];

String _charBefore(String s, int i) =>
    i > 1 && _isLowSurrogate(s.codeUnitAt(i - 1))
        ? s.substring(i - 2, i)
        : s[i - 1];

/// [s] from [from] lowercased, at least [atLeast] code units of it, and for
/// each of those where its character ends in [s]. Dart maps one character to
/// one, so the two Rust maps otherwise are spelled out: "İ" grows a dot, and a
/// capital sigma has two small forms, read here as the same letter.
({String text, List<int> ends}) _fold(String s, [int from = 0, int? atLeast]) {
  final out = StringBuffer();
  final ends = <int>[];
  var i = from;
  while (i < s.length && (atLeast == null || ends.length < atLeast)) {
    final char = _charAt(s, i);
    i += char.length;
    final low = switch (char) {
      'İ' => 'i\u0307',
      'Σ' || 'ς' => 'σ',
      _ => char.toLowerCase(),
    };
    out.write(low);
    for (var k = 0; k < low.length; k++) {
      ends.add(i);
    }
  }
  return (text: out.toString(), ends: ends);
}
