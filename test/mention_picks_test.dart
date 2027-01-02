import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:hollow/src/core/mention_names.dart';
import 'package:hollow/src/core/mention_picks.dart';
import 'package:hollow/src/rust/api/network.dart' show MentionList, MentionRef;

void main() {
  /// A place counted in UTF-16 would name somebody at the wrong word.
  test('places cross to Rust and back as the shared vectors say', () {
    final doc = jsonDecode(File('test/imprint_vectors.json').readAsStringSync());
    var spans = 0;
    for (final v in doc['vectors'] as List) {
      final text = v['post']['text'] as String;
      final at = (v['im']['at'] as List?) ?? const [];
      final units = v['utf16'] as List;
      final named = <NamedSpan>[
        for (var i = 0; i < at.length; i++)
          (start: units[i]['start'] as int, end: units[i]['end'] as int, person: at[i]['id'] as String),
      ];
      final list = mentionListOf(text, named.reversed);
      expect([for (final m in list.people) [m.place, m.length, m.person]],
          [for (final m in at) [m['p'], m['n'], m['id']]], reason: v['name'] as String);
      expect(namedSpans(text, list), named, reason: v['name'] as String);
      for (var i = 0; i < named.length; i++) {
        expect(text.substring(named[i].start, named[i].end), units[i]['word']);
      }
      spans += named.length;
    }
    expect(spans, greaterThan(1), reason: 'the vectors hold mentions');
  });

  test('an imprint holds fifty, and one more would void them all', () {
    final text = '@Mia ' * 51;
    final list = mentionListOf(text, [
      for (var i = 0; i < 51; i++) (start: i * 5, end: i * 5 + 4, person: 'm'),
    ]);
    expect(list.people, hasLength(50));
    expect(list.people.last.place, 245);
  });

  test('a place that does not fit draws no tag', () {
    MentionList list(int place, int length) => MentionList(
        everyone: false, people: [MentionRef(place: place, length: length, person: 'x')]);
    expect(namedSpans('hi @Ann', list(3, 4)), hasLength(1));
    expect(namedSpans('hi @Ann', list(2, 4)), isEmpty);
    expect(namedSpans('hi @Ann', list(3, 5)), isEmpty);
    expect(namedSpans('hi @Ann', list(40, 2)), isEmpty);
  });

  group('a pick', () {
    late MentionPicks picks;
    setUp(() => picks = MentionPicks()..add('hey @Alex ', 4, 9, 'a2'));

    List<String> sent(String text) =>
        [for (final s in picks.inSent(text)) '${s.person}:${text.substring(s.start, s.end)}'];

    test('follows its word through edits around it', () {
      picks.follow('👋 hey @Alex ');
      picks.follow('👋 hey @Alex , look');
      expect(sent('👋 hey @Alex , look'), ['a2:@Alex']);
      picks.follow('@Alex , look');
      expect(sent('@Alex , look'), ['a2:@Alex']);
    });

    test('is gone once its word is touched', () {
      picks.follow('hey @Alx ');
      picks.follow('hey @Alex ');
      expect(sent('hey @Alex'), isEmpty);
    });

    test('is no pick of a longer name typed on', () {
      picks.follow('hey @Alexander');
      expect(sent('hey @Alexander'), isEmpty);
    });

    test('is found again in the trimmed text with its emotes written out', () {
      picks.follow('  :wave: @Bea hey @Alex ');
      expect(sent('[e:wave:abc] @Bea hey @Alex'), ['a2:@Alex']);
    });

    test('of another person for the same word replaces it', () {
      picks.add('hey @Alex ', 4, 9, 'a1');
      expect(sent('hey @Alex'), ['a1:@Alex']);
    });

    test('of two people with one name is asked again when one of them goes', () {
      picks = MentionPicks()
        ..add('@Alex ', 0, 5, 'a1')
        ..add('@Alex @Alex ', 6, 11, 'a2');
      expect(sent('@Alex @Alex'), ['a1:@Alex', 'a2:@Alex']);
      picks.follow('@Alex ');
      expect(sent('@Alex'), isEmpty);
    });

    test('of nobody settles the name and names no one', () {
      final names = MemberNames.held({'a1': ['Alex'], 'a2': ['Alex']});
      picks = MentionPicks()..follow('@Alex and @Alex');
      expect(picks.unclear(names)?.start, 0);
      picks.add('@Alex and @Alex', 0, 5, MentionPicks.nobody);
      expect(picks.unclear(names)?.start, 10);
      picks.add('@Alex and @Alex', 10, 15, 'a2');
      expect(picks.unclear(names), isNull);
      expect([for (final s in picks.inSent('@Alex and @Alex')) (s.start, s.person)], [(10, 'a2')]);
    });

    test('does not answer for the longer name it was typed on to', () {
      final names = MemberNames.held({
        'a1': ['Alex', 'Alexander'],
        'a2': ['Alex', 'Alexander'],
      });
      picks.follow('hey @Alexander ');
      expect(picks.unclear(names)?.people, ['a1', 'a2']);
    });

    test('comes back with the post that failed to send', () {
      final spans = picks.inSent('hey @Alex');
      picks.follow('');
      picks.restore(' hey @Alex', 'hey @Alex', spans);
      expect(sent('hey @Alex'), ['a2:@Alex']);
    });
  });

  test('only a name several people have, and nobody was picked for, is unclear', () {
    final names = MemberNames.held({
      'a1': ['Alex', 'Lexi'],
      'a2': ['alex'],
      'm': ['Mia'],
    });
    UnclearMention? unclear(String text, [List<NamedSpan> picked = const []]) =>
        firstUnclear(text, names, picked);
    expect(unclear('@Alex hi')?.people, ['a1', 'a2']);
    expect(unclear('@Mia and @Lexi, x@Alex'), isNull);
    expect(unclear('@Alex hi', [(start: 0, end: 5, person: 'a2')]), isNull);
    expect(unclear('@Alex and @Alex', [(start: 0, end: 5, person: 'a2')])?.start, 10);
    expect(names.mentionAt('@mia', 0)?.people, ['m']);
    expect(MemberNames.held({'a1': ['Alex']}), isNot(MemberNames.held({'a2': ['Alex']})));
    expect(MemberNames.held({'a1': ['Alex']}), MemberNames.held({'a1': ['alex ']}));
  });

  test('editing a post keeps whom it named', () {
    const old = 'hey @Alex and @Alex';
    final list = mentionListOf(old, [
      (start: 4, end: 9, person: 'a2'),
      (start: 14, end: 19, person: 'a1'),
    ]);
    List<(int, String)> after(String now) =>
        [for (final s in spansAfterEdit(old, list, now)) (s.start, s.person)];
    expect(after('oh hey @Alex or @Alex!'), [(7, 'a2'), (16, 'a1')]);
    expect(after('hey @Alex and @Alex, @Mia'), [(4, 'a2'), (14, 'a1')]);
    expect(after('hey @Alexa and @Alex'), [(15, 'a1')]);
    expect(after('hey @Alex'), isEmpty, reason: 'nothing says which one is left');
    expect(spansAfterEdit(old, null, old), isEmpty);
  });

  test('two lists of the same people are the same', () {
    NamedPeople of(String person) => NamedPeople(
        mentionListOf('@Alex', [(start: 0, end: 5, person: person)]));
    expect(of('a1'), of('a1'));
    expect(of('a1').hashCode, of('a1').hashCode);
    expect(of('a1'), isNot(of('a2')));
    expect(NamedPeople.of(null), isNull);
  });
}
