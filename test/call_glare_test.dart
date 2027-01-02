import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:hollow/src/core/providers/call_provider.dart';
import 'package:hollow/src/core/providers/identity_provider.dart';
import 'package:hollow/src/core/providers/settings_provider.dart';
import 'package:hollow/src/core/services/call_glare.dart';
import 'package:hollow/src/core/services/camera_lane.dart';
import 'package:hollow/src/core/services/sound_service.dart';
import 'package:hollow/src/core/services/voice_service.dart';
import 'package:hollow/src/rust/frb_generated.dart';

import 'helpers/fake_frame_cryptor.dart';
import 'helpers/fake_jsep.dart';
import 'helpers/old_call.dart';
import 'helpers/test_app.dart';
import 'helpers/vc_pair.dart';

/// Two re-offers of a 1:1 call that cross: what both ends changed reaches the
/// other one within about 2 s, whoever's offer wins and whether or not one end
/// is a released build, which drops its own offer and never makes it again.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() {
    RustLib.initMock(api: _Node());
    SoundService.enabled = false;
  });
  setUp(() {
    mockNativeMic();
    CameraLane.debugForgetCameras();
    CameraLane.debugStaysOpen = false;
    FakeJsepPc.modelReceivers = true;
    // As the plugin does, every offer asks to receive both kinds.
    FakeJsepPc.modelOfferToReceive = true;
  });
  tearDown(() async {
    for (final call in _Call.all) {
      await call.close();
    }
    _Call.all.clear();
    _Pc.unsealed.clear();
    CameraLane.debugStaysOpen = null;
    FakeJsepPc.modelReceivers = false;
    FakeJsepPc.modelOfferToReceive = false;
    FakeJsepPc.modelIce = false;
    CallNotifier.unansweredOfferWait = const Duration(seconds: 5);
  });

  for (final (old, name) in [
    (null, 'two of ours'),
    ('a', 'a released build as the lower id'),
    ('b', 'a released build as the higher id'),
  ]) {
    group('$name:', () {
      test('any two changes that cross', () async {
        await Future.wait([
          for (final caller in ['a', 'b'])
            for (final x in ['audio', 'video'])
              for (final y in ['audio', 'video'])
                () async {
                  final call = await _Call.start(
                      '$caller calls, a changes $x, b changes $y',
                      old: old, caller: caller);
                  await call.cross(
                      () => call.a.change(x), () => call.b.change(y));
                  await call.expectSettles();
                }(),
        ]);
      });

      test('a third change while the first two are repaired', () async {
        await Future.wait([
          for (final late in ['a', 'b'])
            () async {
              final call = await _Call.start('$late changes again', old: old);
              await call.cross(
                  () => call.a.change('audio'), () => call.b.change('video'));
              await call.until(() => call.count('sdp_answer') > 0);
              await call.end(late).change('audio');
              await call.expectSettles(offers: 6);
            }(),
        ]);
      });

      test('a third change before the lost offer is answered', () async {
        await Future.wait([
          for (final late in ['a', 'b'])
            () async {
              final call = await _Call.start('$late changes again', old: old);
              await call.cross(
                  () => call.a.change('video'), () => call.b.change('audio'));
              await Future<void>.delayed(const Duration(milliseconds: 300));
              await call.end(late).change('audio');
              // A released build that offers again fails its next try too.
              await call.expectSettles(
                  offers: 7, withinMs: old == null ? 2000 : 3500);
            }(),
        ]);
      });

      test('an offer that comes while ours is being made', () async {
        await Future.wait([
          for (final slow in ['a', 'b'].where((id) => id != old))
            () async {
              final call = await _Call.start('$slow is slow', old: old);
              final held = call.end(slow);
              final gate = held.pc.offerGate = Completer<void>();
              final changing = held.change('video');
              await call.until(() => held.pc.offering);
              await call.other(held).change('audio');
              await call.until(() => call.arrived.contains('sdp_offer'));
              gate.complete();
              await changing;
              await call.expectSettles();
            }(),
        ]);
      });

      test('at every gap between the two, from either side first', () async {
        await Future.wait([
          for (final gapMs in [-60, -25, -10, 0, 10, 25, 60])
            () async {
              final call = await _Call.start('$gapMs ms apart', old: old);
              final first = gapMs < 0 ? call.a : call.b;
              final changing = first.change('audio');
              await Future<void>.delayed(Duration(milliseconds: gapMs.abs()));
              await Future.wait([changing, call.other(first).change('video')]);
              // One that comes while a released build makes its own waits 2 s
              // there, and then fails its first try.
              await call.expectSettles(withinMs: old == null ? 2000 : 3800);
            }(),
        ]);
      });
    });
  }

  test('the peer\'s offer that follows its answer at once is no crossing one',
      () async {
    final call = await _Call.start('');
    await call.cross(
        () => call.a.change('audio'), () => call.b.change('video'));
    // The answer takes longer to apply than the next offer to come.
    call.a.pc.remoteTakes = const Duration(milliseconds: 150);
    await call.expectSettles();
  });

  test('an ICE restart that crosses a microphone switch is carried out',
      () async {
    FakeJsepPc.modelIce = true;
    await Future.wait([
      for (final old in [null, 'a', 'b'])
        for (final restarts in ['a', 'b'])
          () async {
            final call =
                await _Call.start('$restarts restarts, released: $old', old: old);
            final before = (call.a.pc.ice, call.b.pc.ice);
            final one = call.end(restarts);
            await call.cross(
                one.restartIce, () => call.other(one).change('audio'));
            await call.expectSettles();
            expect(call.a.pc.ice, isNot(before.$1), reason: '$call');
            expect(call.b.pc.ice, isNot(before.$2), reason: '$call');
            // Once carried, no later offer restarts it again.
            final after = (call.a.pc.ice, call.b.pc.ice);
            for (final x in [call.a, call.b]) {
              await x.change('audio');
              await call.expectSettles(offers: 7);
            }
            expect((call.a.pc.ice, call.b.pc.ice), after, reason: '$call');
          }(),
    ]);
  });

  test('a released peer is asked only for what its answer did not bring',
      () async {
    await Future.wait([
      for (final (ours, theirs, asked) in [
        // Every offer of ours has a section to receive a picture on.
        ('audio', 'video', <String>[]),
        ('video', 'audio', ['audio']),
        // Our new section receives too: its waiting track took that one.
        ('audio', 'audio', <String>[]),
        ('video', 'video', <String>[]),
      ])
        () async {
          final call =
              await _Call.start('we change $ours, it $theirs', old: 'b');
          await call.cross(
              () => call.a.change(ours), () => call.b.change(theirs));
          await call.expectSettles();
          expect(call.a.pc.asked, asked, reason: '$call');
        }(),
    ]);
  });

  group('our offer stops the section the other one\'s new voice took:', () {
    /// The peer's switched microphone rides the mirror of a section of ours
    /// that only we sent on, which our crossing offer stops.
    Future<_Call> stopped(String? old, {bool heals = true}) async {
      final call = await _Call.start('released: $old', old: old);
      if (call.b case final _Released b) b.old.heals = heals;
      await call.a.change('audio');
      await call.until(() => call.delivered && call.a.pc.live.length > 1);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      call.log.clear();
      await call.cross(
          () => call.a.change('audio'), () => call.b.change('audio'));
      return call;
    }

    test('it is heard again', () async {
      await Future.wait([
        for (final old in [null, 'b'])
          () async {
            final call = await stopped(old);
            // A released build's repair can cross our question: two tries.
            await call.expectSettles(
                offers: 6, withinMs: old == null ? 2000 : 3500);
          }(),
      ]);
    });

    test('a build that never sends it again gets a rebuilt connection',
        () async {
      VoiceService.peerVoiceHealWait = const Duration(milliseconds: 500);
      addTearDown(
          () => VoiceService.peerVoiceHealWait = const Duration(seconds: 4));
      final call = await stopped('b', heals: false);
      await call.until(() => call.log.contains('>b media_restart'));
    });
  });

  test('our offer that stood and was lost on the way is sent again', () async {
    CallNotifier.unansweredOfferWait = const Duration(milliseconds: 700);
    await Future.wait([
      for (final old in [null, 'b'])
        () async {
          final call = await _Call.start('released: $old', old: old);
          await call.cross(
              () => call.a.change('audio'), () => call.b.change('video'),
              lost: ('b', 'sdp_offer'));
          await call.expectSettles(withinMs: old == null ? 2000 : 3000);
        }(),
    ]);
  });

  test('an offer for the connection ours replaces takes nothing from it',
      () async {
    final call = await _Call.start('');
    // Of the lowest session there is: by the ids it would win.
    final stale = (await call.b.pc.createOffer())
        .sdp!
        .replaceFirst(RegExp(r'o=- \d+'), 'o=- 0');
    final b = call.b as _Ours;
    await b.svc.createOffer(b.peer, 'c1');
    await b.svc.createRenegotiationOffer();
    await b.hear(b.peer, 'sdp_offer',
        jsonEncode({'call_id': 'c1', 'sdp': markSettlesGlare(stale)}));
    expect(b.pc.signalingState,
        RTCSignalingState.RTCSignalingStateHaveLocalOffer);
    expect(call.count('sdp_answer'), 0);
  });

  test('the offer of the lower session id stands, compared as text', () async {
    await Future.wait([
      for (final lower in ['a', 'b'])
        for (final caller in ['a', 'b'])
          () async {
            final call = await _Call.start('$lower is lower, $caller calls',
                lower: lower, caller: caller);
            await call.cross(
                () => call.a.change('audio'), () => call.b.change('video'));
            await call.expectSettles();
            // Who gives way answers, and offers its own change afterwards.
            expect(call.log.where((l) => l.contains('sdp_')).skip(2), [
              '>$lower sdp_answer',
              '>$lower sdp_offer',
              '>${call.other(call.end(lower)).id[0]} sdp_answer',
            ], reason: '$call');
          }(),
    ]);
  });

  test('an end that knows the other only by a device settles it too', () async {
    await Future.wait([
      for (final device in ['zz', '0'])
        for (final lower in ['a', 'b'])
          () async {
            final call = await _Call.start('b knows $device, $lower is lower',
                deviceOfA: device, lower: lower);
            await call.cross(
                () => call.a.change('audio'), () => call.b.change('video'));
            await call.expectSettles();
          }(),
    ]);
  });

  test('an offer that copies our session id changes nothing of ours', () {
    String sdp(String id) =>
        markSettlesGlare('v=0\r\no=- $id 2 IN IP4 127.0.0.1\r\ns=-\r\n');
    expect(ourOfferStands('7', sdp('7')), isTrue);
    expect(ourOfferStands('7', sdp('70')), isTrue);
    expect(ourOfferStands('70', sdp('7')), isFalse);
    expect(ourOfferStands(null, sdp('7')), isTrue);
  });

  test('crossing offers settle on a slow line too', () async {
    await Future.wait([
      for (final ms in [150, 400, 900])
        () async {
          final call = await _Call.start('$ms ms one way');
          call.way = Duration(milliseconds: ms);
          await call.cross(
              () => call.a.change('audio'), () => call.b.change('video'));
          await call.expectSettles(withinMs: 4 * ms + 600);
        }(),
    ]);
  });

  test('an ICE restart asked for while an offer is open goes with the next',
      () async {
    FakeJsepPc.modelIce = true;
    final call = await _Call.start('');
    final before = call.a.pc.ice;
    await call.a.change('audio');
    await call.until(() =>
        call.a.pc.signalingState ==
        RTCSignalingState.RTCSignalingStateHaveLocalOffer);
    await call.a.restartIce();
    await call.expectSettles();
    expect(call.a.pc.ice, isNot(before), reason: '$call');
    final after = call.a.pc.ice;
    await call.a.change('audio');
    await call.expectSettles();
    expect(call.a.pc.ice, after, reason: '$call');
  });

  test('an offer sent again before its answer leaves the restart owed',
      () async {
    FakeJsepPc.modelIce = true;
    final call = await _Call.start('');
    final a = call.a as _Ours;
    final before = a.pc.ice;
    final first = (await a.svc.createRenegotiationOffer())!;
    a.svc.restartIceNextOffer();
    // No answer came in time: the open offer is made once more, without it.
    final again = (await a.svc.createRenegotiationOffer())!;
    expect(iceUfragOf(again), iceUfragOf(first));
    await a.svc.handleAnswer(
        (await (call.b as _Ours).svc.handleRenegotiationOffer(again))!);
    await call.expectSettles();
    expect(a.pc.ice, isNot(before), reason: '$call');
  });

  test('an ICE restart the engine refuses is not offered for for ever',
      () async {
    final call = await _Call.start('');
    call.a.pc.restartFails = true;
    await call.a.restartIce();
    await call.expectSettles(offers: 1);
  });

  for (final (name, rebuild) in [
    ('we rebuild', (_Ours a) => a.call.debugRebuildMediaSession()),
    (
      'the peer rebuilds',
      (_Ours a) => (a.other as _Ours).call.debugRebuildMediaSession()
    ),
  ]) {
    test('an answer native never applied holds nothing back once $name',
        () async {
      final call = await _Call.start('');
      final a = call.a as _Ours;
      final stuck = a.pc.remoteGate = Completer<void>();
      await a.change('audio');
      await call.until(() => call.arrived.contains('sdp_answer'));
      // Waits behind the answer, for the connection that goes.
      await call.b.change('audio');
      await call.until(() => call.count('sdp_offer') == 2);
      await Future<void>.delayed(const Duration(milliseconds: 60));
      await rebuild(a);
      await call.until(() =>
          a.pc.remoteGate == null &&
          a.pc.signalingState == RTCSignalingState.RTCSignalingStateStable &&
          call.delivered);
      final offers = call.count('sdp_offer');
      // The old step lands in the middle of the new connection's next round.
      final gate = a.pc.offerGate = Completer<void>();
      final changing = a.change('audio');
      await call.until(() => a.pc.offering);
      int answers() => call.log.where((l) => l == '>b sdp_answer').length;
      final before = answers();
      stuck.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      await call.b.change('audio');
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(answers(), before, reason: 'ours is still being made, $call');
      gate.complete();
      await changing;
      await call.until(() => call.delivered);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(call.delivered, isTrue, reason: '$call');
      expect(call.count('sdp_offer'), greaterThan(offers), reason: '$call');
    });
  }

  for (final old in [null, 'a', 'b']) {
    test('no description lets an unsealed track out, released: $old', () async {
      final shut = <String>[];
      await Future.wait([
        for (var seed = 0; seed < 16; seed++)
          () async {
            final r = math.Random(seed);
            String kind() => r.nextBool() ? 'audio' : 'video';
            final call = await _Call.start('seed $seed', old: old);
            call.way = Duration(milliseconds: seed.isEven ? 10 : 60);
            final (one, two) = (kind(), kind());
            await call.cross(
                () => call.a.change(one), () => call.b.change(two));
            if (r.nextBool()) {
              await Future<void>.delayed(
                  Duration(milliseconds: r.nextInt(300)));
              await call.end(r.nextBool() ? 'a' : 'b').change('audio');
            }
            await call.expectSettles(withinMs: 6000, offers: 9);
            await Future<void>.delayed(const Duration(milliseconds: 1000));
            for (final x in [call.a, call.b].whereType<_Ours>()) {
              for (final kind in x.other.kinds) {
                final track = x.other.trackOf(kind);
                final mid = x.other.pc.live
                    .firstWhere((t) => t.sender.track?.id == track)
                    .mid;
                final rx = x.pc.live.firstWhere((t) => t.mid == mid).receiver;
                if (!x.cryptors.opens(rx) ||
                    kind == 'audio' &&
                        x.svc.debugAudioGuard!.volumeNow(rx) <= 0) {
                  shut.add('${x.id} does not open $kind $track: $call');
                }
              }
            }
          }(),
      ]);
      expect(_Pc.unsealed, isEmpty);
      expect(shut, isEmpty);
    });
  }

  test('every voice description names who settles crossing offers', () async {
    final call = await _Call.start('');
    final a = call.a as _Ours, b = call.b as _Ours;
    final offer = (await a.svc.createRenegotiationOffer())!;
    final answer = (await b.svc.handleRenegotiationOffer(offer))!;
    for (final sdp in [a.first!, b.first!, offer, answer]) {
      expect(sdpSettlesGlare(sdp), isTrue);
    }
    expect(sdpSettlesGlare('v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\n'), isFalse);
    await a.svc.handleAnswer(answer);
  });
}

/// Hands each signal to the call it belongs to.
class _Node implements RustLibApi {
  @override
  Future<String?> crateApiStorageLoadSetting({required String key}) async =>
      null;

  @override
  Future<String?> crateApiNetworkGetLocalDevicePeerId() async => 'me';

  @override
  dynamic noSuchMethod(Invocation invocation) {
    final name = invocation.memberName.toString();
    if (name.contains('crateApiNetworkCallSendSignal')) {
      final args = invocation.namedArguments;
      final to = '${args[#peerId]}';
      for (final call in _Call.all) {
        final end = call.named(to);
        if (end != null) {
          call.send(end, '${args[#signalType]}', '${args[#payload]}');
        }
      }
    }
    return name.contains('crateApi')
        ? Future<Null>.value()
        : super.noSuchMethod(invocation);
  }
}

/// One call between `a<n>` and `b<n>`, and the node between them: every signal
/// arrives in order, [way] later.
class _Call {
  _Call._(this.name);
  static final all = <_Call>[];
  static int _n = 0;
  Duration way = const Duration(milliseconds: 20);

  final String name;
  late final _End a, b;
  String? _deviceOfA;
  final log = <String>[];
  final arrived = <String>[];
  final _held = <(_End, String, String)>[];
  bool _holding = false, _over = false;

  /// [old]: that end is a released build. [caller] makes the first offer.
  /// [deviceOfA]: b knows a by this device of it, and cannot tell whose it is.
  /// [lower] has the session id that is lower as text, though not as a number.
  static Future<_Call> start(String name,
      {String? old,
      String caller = 'a',
      String? deviceOfA,
      String lower = 'a'}) async {
    final call = _Call._(name);
    final n = _n++;
    final device = deviceOfA == null ? null : '$deviceOfA$n';
    call._deviceOfA = device;
    call.a = old == 'a' ? _Released('a$n', call) : _Ours('a$n', 'b$n');
    call.b = old == 'b'
        ? _Released('b$n', call)
        : _Ours('b$n', device ?? 'a$n');
    for (final x in [call.a, call.b]) {
      x.other = call.other(x);
      x.sessions = x.id.startsWith(lower) ? '100' : '9';
    }
    all.add(call);
    final from = call.end(caller), to = call.other(from);
    await from.accept(await to.answer(await from.dial()));
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(call.delivered, isTrue, reason: '$call');
    return call;
  }

  _End end(String which) => which == 'a' ? a : b;
  _End other(_End end) => identical(end, a) ? b : a;
  _End? named(String id) => id == a.id || id == _deviceOfA
      ? a
      : id == b.id
          ? b
          : null;

  int count(String type) => log.where((l) => l.endsWith(type)).length;

  Future<void> until(bool Function() done) async {
    for (var i = 0; i < 400 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(done(), isTrue, reason: '$this');
  }

  void send(_End to, String type, String payload) {
    if (_over) return;
    log.add('>${identical(to, a) ? 'a' : 'b'} $type');
    _holding ? _held.add((to, type, payload)) : _deliver(to, type, payload);
  }

  void _deliver(_End to, String type, String payload) => Timer(way, () {
        if (_over) return;
        arrived.add(type);
        final from = other(to);
        unawaited(to.hear(
            identical(from, a) ? _deviceOfA ?? a.id : from.id, type, payload));
      });

  /// Both change something, and neither hears of the other's before its own
  /// offer is out. [lost] = to whom, which signal never arrives.
  Future<void> cross(Future<void> Function() one, Future<void> Function() two,
      {(String, String)? lost}) async {
    _holding = true;
    await Future.wait([one(), two()]);
    await until(() => count('sdp_offer') >= 2);
    _holding = false;
    for (final (to, type, payload) in _held) {
      if (lost != null && identical(to, end(lost.$1)) && type == lost.$2) {
        continue;
      }
      _deliver(to, type, payload);
    }
    _held.clear();
  }

  /// Everything both ends send now arrives at the other.
  bool get delivered =>
      a.kinds.every((k) => a.heardBy(b, k)) &&
      b.kinds.every((k) => b.heardBy(a, k));

  /// Waits until both ends hear all of it, says how long that took, and that
  /// nothing is offered any more afterwards.
  Future<void> expectSettles({int withinMs = 2000, int offers = 4}) async {
    final watch = Stopwatch()..start();
    while (!delivered && watch.elapsedMilliseconds < 6000) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(delivered, isTrue, reason: '$this');
    expect(watch.elapsedMilliseconds, lessThan(withinMs), reason: '$this');
    await Future<void>.delayed(const Duration(milliseconds: 400));
    final quiet = log.length;
    await Future<void>.delayed(const Duration(milliseconds: 2200));
    expect(log, hasLength(quiet), reason: 'still offering, $this');
    expect(delivered, isTrue, reason: 'it did not last, $this');
    expect(log.where((l) => l.endsWith('media_restart')), isEmpty,
        reason: 'the connection was rebuilt for nothing, $this');
    for (final x in [a, b]) {
      expect(x.pc.signalingState, RTCSignalingState.RTCSignalingStateStable,
          reason: '$this');
    }
    expect(count('sdp_offer'), lessThanOrEqualTo(offers), reason: '$this');
  }

  Future<void> close() async {
    _over = true;
    await a.close();
    await b.close();
  }

  @override
  String toString() => [
        name,
        for (final x in [a, b])
          '${x.id}: ${[
            for (final t in x.pc.live)
              '${t.kind} ${t.mid} ${t.sender.track?.id} ${t.current?.name}'
          ]}',
        '$log',
      ].join('\n');
}

/// A connection whose offer and whose remote descriptions can be made to wait.
class _Pc extends FakeJsepPc {
  _Pc(super.name);
  Completer<void>? offerGate;
  bool offering = false;
  Duration? remoteTakes;

  /// Holds every remote description until it completes, or for ever.
  Completer<void>? remoteGate;
  bool restartFails = false;

  /// Whether a sender has its cryptor; null = nobody seals here.
  bool Function(RTCRtpSender sender)? sealed;
  static final unsealed = <String>[];
  Set<String> _offered = {};

  /// The kinds a section was added for that no track of ours goes on.
  final asked = <String>[];

  @override
  Future<RTCRtpTransceiver> addTransceiver(
      {MediaStreamTrack? track,
      RTCRtpMediaType? kind,
      RTCRtpTransceiverInit? init}) async {
    asked.add(
        kind == RTCRtpMediaType.RTCRtpMediaTypeVideo ? 'video' : 'audio');
    return super.addTransceiver(track: track, kind: kind, init: init);
  }

  @override
  Future<RTCSessionDescription> createOffer(
      [Map<String, dynamic>? constraints]) async {
    offering = true;
    await offerGate?.future;
    offering = false;
    return super.createOffer(constraints);
  }

  static Set<String> _midsOf(RTCSessionDescription d) => {
        for (final m in RegExp(r'a=mid:(\S+)').allMatches(d.sdp ?? '')) m[1]!,
      };

  @override
  Future<void> setLocalDescription(RTCSessionDescription d) async {
    for (final t in live) {
      if (d.type != 'rollback' &&
          t.sender.track != null &&
          sealed?.call(t.sender) == false) {
        unsealed.add('$name ${d.type} ${t.sender.track!.id}');
      }
    }
    await super.setLocalDescription(d);
    if (d.type == 'offer') _offered = _midsOf(d);
  }

  @override
  Future<void> setRemoteDescription(RTCSessionDescription d) async {
    if (remoteTakes != null) await Future<void>.delayed(remoteTakes!);
    await remoteGate?.future;
    // libwebrtc: an answer lists the offer's sections, and no offer leaves out
    // one of the last round.
    final mids = _midsOf(d);
    if (d.type == 'answer' &&
            !(mids.length == _offered.length && mids.containsAll(_offered)) ||
        d.type == 'offer' &&
            live.any((t) => t.current != null && !mids.contains(t.mid))) {
      throw StateError('$name: sections of the ${d.type} do not fit');
    }
    await super.setRemoteDescription(d);
  }

  @override
  Future<void> restartIce() async {
    if (restartFails) throw StateError('$name: restartIce');
    await super.restartIce();
  }
}

abstract class _End {
  _End(this.id);
  final String id;
  late final _End other;

  /// What the session ids of its connections begin with.
  late final String sessions;
  _Pc? _pc;
  _Pc get pc => _pc!;
  set pc(_Pc made) => _pc = made..session = '$sessions${made.session}';

  Future<String> dial();
  Future<String> answer(String offer);
  Future<void> accept(String answer);

  /// The person switches the microphone, or turns the camera on.
  Future<void> change(String kind);
  Future<void> restartIce();
  Future<void> hear(String from, String type, String payload);
  Future<void> close();

  /// What this end sends by now: its camera once it is on.
  final kinds = <String>{'audio'};
  String? trackOf(String kind);

  bool heardBy(_End other, String kind) {
    final track = trackOf(kind);
    return track != null && pc.deliversTo(other.pc, track);
  }
}

class _Ours extends _End {
  _Ours(super.id, this.peer) {
    c = ProviderContainer(
        overrides: hollowTestOverrides(extra: [
      identityProvider.overrideWith(() => _Me(id)),
      callProvider.overrideWith(() => _InCall(id, peer)),
    ]));
    call = c.read(callProvider.notifier);
    svc
      ..debugCryptorFactory = cryptors
      ..pcFactory = (_) async => pc = _Pc(id)..sealed = cryptors.seals;
  }

  final String peer;
  late final ProviderContainer c;
  late final CallNotifier call;
  final cryptors = FakeFrameCryptorFactory();
  String? first;
  int _mics = 0;

  VoiceService get svc => call.debugVoiceService;

  @override
  Future<String> dial() async {
    await c.read(audioInputDeviceProvider.future);
    first = await svc.createOffer(peer, 'c1');
    await svc.setSframeKey(peer, Uint8List(32));
    return first!;
  }

  @override
  Future<String> answer(String offer) async {
    await c.read(audioInputDeviceProvider.future);
    first = await svc.handleOffer(peer, 'c1', offer);
    await svc.setSframeKey(peer, Uint8List(32));
    return first!;
  }

  @override
  Future<void> accept(String answer) => svc.handleAnswer(answer);

  @override
  Future<void> change(String kind) async {
    if (kind == 'video') {
      await call.toggleVideo();
      kinds.add('video');
      return;
    }
    final was = trackOf('audio');
    await c
        .read(audioInputDeviceProvider.notifier)
        .setDevice('mic ${++_mics}');
    for (var i = 0; i < 200 && trackOf('audio') == was; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 2));
    }
  }

  @override
  Future<void> restartIce() async {
    svc.restartIceNextOffer();
    svc.onMicResent!();
  }

  @override
  Future<void> hear(String from, String type, String payload) =>
      call.handleCallSignal(from, type, payload);

  @override
  String? trackOf(String kind) => pc.live
      .where((t) => t.kind == kind && !t.stopping)
      .map((t) => t.sender.track?.id)
      .nonNulls
      .firstOrNull;

  @override
  Future<void> close() async {
    await call.endCall();
    c.dispose();
  }
}

class _Released extends _End {
  _Released(super.id, _Call call) {
    final made = _Pc(id);
    _pc = made;
    old = OldCall(
        made, (type, payload) => call.send(call.other(this), type, payload));
  }

  late final OldCall old;

  @override
  Future<String> dial() => old.start(null);
  @override
  Future<String> answer(String offer) => old.start(offer);
  @override
  Future<void> accept(String answer) => old.accept(answer);
  @override
  Future<void> change(String kind) {
    kinds.add(kind);
    return old.change(kind);
  }

  @override
  Future<void> restartIce() async {
    await pc.restartIce();
    await old.offer();
  }

  @override
  Future<void> hear(String from, String type, String payload) =>
      old.hear(type, payload);
  @override
  String? trackOf(String kind) => old.trackOf(kind);
  @override
  Future<void> close() async => old.end();
}

class _InCall extends CallNotifier {
  _InCall(this.me, this.peer);
  final String me, peer;

  @override
  CallState build() {
    super.build();
    return CallState(
      status: CallStatus.active,
      peerId: peer,
      callId: 'c1',
      direction: CallDirection.outgoing,
    );
  }

  @override
  VoiceService createVoiceService() =>
      VoiceService(localPeerId: me, iceServers: const {});
}

class _Me extends IdentityNotifier {
  _Me(this.id);
  final String id;
  @override
  IdentityState build() => IdentityState(peerId: id);
  @override
  Future<void> load() async {}
}
