// The staff removal formats against the vectors Rust reads too (test/imprint_vectors.json,
// test/removal_vectors.json, both written by scripts/removal_vectors.py). Dart signs
// nothing; it must count a mention's place as the imprint does, and this third reading
// keeps the vectors honest.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> _read(String name) =>
    jsonDecode(File('test/$name').readAsStringSync()) as Map<String, dynamic>;

Uint8List _u32(int v) => (ByteData(4)..setUint32(0, v)).buffer.asUint8List();
Uint8List _u64(int v) => (ByteData(8)..setInt64(0, v)).buffer.asUint8List();
List<int> _part(List<int> bytes) => [..._u32(bytes.length), ...bytes];
List<int> _text(String s) => _part(utf8.encode(s));

String _digest(String domain, List<List<int>> parts) => sha256.convert([
  ..._text(domain),
  for (final p in parts) ..._part(p),
]).toString();

List<int> _hex(String s) => [
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
];

/// The same span in code points, which is what an imprint signs.
({int place, int length}) _inScalars(String text, int start, int end) => (
  place: text.substring(0, start).runes.length,
  length: text.substring(start, end).runes.length,
);

void main() {
  final imprints = _read('imprint_vectors.json');
  final removals = _read('removal_vectors.json');
  final vectors = (imprints['vectors'] as List).cast<Map<String, dynamic>>();

  test('a mention is counted in code points, not in UTF-16 units', () {
    var seen = 0;
    for (final v in vectors) {
      final text = v['post']['text'] as String;
      final at = (v['im']['at'] as List?) ?? const [];
      final spans = v['utf16'] as List;
      expect(spans.length, at.length);
      for (var i = 0; i < at.length; i++) {
        final (start, end) = (spans[i]['start'] as int, spans[i]['end'] as int);
        expect(text.substring(start, end), spans[i]['word']);
        final span = _inScalars(text, start, end);
        expect((span.place, span.length), (at[i]['p'], at[i]['n']));
        expect(
          start,
          greaterThan(span.place),
          reason: 'an emoji stands before',
        );
        seen++;
      }
    }
    expect(seen, 2);
  });

  test('text, mention and name values', () {
    for (final v in vectors) {
      final im = v['im'] as Map<String, dynamic>;
      final post = v['post'] as Map<String, dynamic>;
      final salt = base64Decode(im['tsalt'] as String);
      expect(
        _digest('hollow-text1', [salt, utf8.encode(post['text'])]),
        v['text_value'],
        reason: v['name'],
      );
      final at = (im['at'] as List?) ?? const [];
      final list = [
        im['all'] == true ? 1 : 0,
        ..._u32(at.length),
        for (final m in at) ...[
          ..._u32(m['p']),
          ..._u32(m['n']),
          ..._text(m['id']),
        ],
      ];
      expect(
        _digest('hollow-at1', [salt, list]),
        v['mention_value'],
        reason: v['name'],
      );
      final file = im['file'] as Map<String, dynamic>?;
      expect(
        file == null
            ? null
            : _digest('hollow-name1', [
                base64Decode(file['nsalt'] as String),
                utf8.encode(post['file_id']),
                utf8.encode(file['name']),
              ]),
        v['name_value'],
        reason: v['name'],
      );
    }
  });

  test('entry ids, body hashes and the numbering of a chain', () {
    final entries = (removals['entries'] as List).cast<Map<String, dynamic>>();
    expect(
      entries.map((e) => e['kind']).toSet(),
      containsAll([1, 2, 3, 4, 5, 6, 7, 8, 900]),
    );
    final last = <String, String>{};
    for (final e in entries) {
      final wire = e['wire'] as Map<String, dynamic>;
      final head = base64Decode(wire['head'] as String);
      expect(_digest('hollow-removal1', [head]), e['id'], reason: e['name']);
      final body = _digest('hollow-removal-body1', [
        base64Decode(wire['body'] as String),
      ]);
      final expected = [
        0,
        1,
        ..._text(removals['server']),
        ..._text(e['by']),
        ..._text(e['device']),
        e['rank'],
        ..._hex(e['chain']),
        ..._u64(e['n']),
        ..._hex(e['prev']),
        ..._u64(e['at']),
        e['kind'] >> 8,
        e['kind'] & 0xff,
        ..._hex(body),
        ..._part(_hex(e['ext'])),
      ];
      expect(head, expected, reason: e['name']);
      expect(e['prev'], last[e['chain']] ?? '0' * 64, reason: e['name']);
      last[e['chain'] as String] = e['id'] as String;
      final nonce = _hex((e['chain'] as String).substring(0, 32));
      final tag = _digest('hollow-removal-chain1', [
        utf8.encode(removals['server']),
        utf8.encode(e['by']),
        utf8.encode(e['device']),
        nonce,
      ]);
      expect(
        (e['chain'] as String).substring(32),
        tag.substring(0, 32),
        reason: e['name'],
      );
    }
  });

  test('the log digest', () {
    final heads = [
      for (final h in removals['log']['heads'] as List)
        [..._hex(h['chain']), ..._u64(h['n']), ..._hex(h['hash'])],
    ];
    final list = [..._u32(heads.length), for (final h in heads) ...h];
    expect(
      _digest('hollow-removal-log1', [
        utf8.encode(removals['server']),
        list,
      ]).substring(0, 16),
      removals['log']['digest'],
    );
  });
}
