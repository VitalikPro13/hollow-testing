import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:hollow/src/core/services/ice_repair.dart';
import 'package:hollow/src/core/services/voice_channel_service.dart';
import 'package:hollow/src/rust/frb_generated.dart';

import 'helpers/fake_frame_cryptor.dart';
import 'helpers/fake_jsep.dart';
import 'helpers/vc_pair.dart';

/// An offer of a voice channel peer that comes right behind its answer. The
/// signals of one peer are handled side by side, so it can be read while that
/// answer is still being applied; judged as one that crossed our offer, which
/// is answered by then, it is lost and the peer's change is never heard.
late WireApi wire;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  wire = WireApi();
  setUpAll(() => RustLib.initMock(api: wire));

  late VoiceChannelService a, b;
  late Map<String, VoiceChannelService> members;
  final built = <_Pc>[];

  _Pc legOf(String name) =>
      built.lastWhere((p) => p.name.startsWith('$name#'));

  /// Everything [from] sends now, its sound at least, reaches the other one.
  bool heard(String from) {
    final pc = legOf(from), far = legOf(from == 'a' ? 'b' : 'a');
    final tracks = pc.live.map((t) => t.sender.track).nonNulls.toList();
    return tracks.any((t) => t.kind == 'audio') &&
        tracks.every((t) => pc.deliversTo(far, t.id!));
  }

  void expectSettled() {
    expect(heard('a'), isTrue, reason: 'b does not hear a: ${wire.sent}');
    expect(heard('b'), isTrue, reason: 'a does not hear b: ${wire.sent}');
    for (final x in ['a', 'b']) {
      expect(legOf(x).now, RTCSignalingState.RTCSignalingStateStable,
          reason: '$x waits for an answer nobody will send: ${wire.sent}');
    }
  }

  Future<void> hear(WireMsg m) =>
      members[m.to]!.handleSignal(m.from, m.type, m.payload, 'srv', 'vc');

  /// Hands over what is on the wire, all at once: the event loop never waits
  /// for one signal before it hands over the next.
  Future<void> burst() async {
    final all = List.of(wire.queue);
    wire.queue.clear();
    await Future.wait([for (final m in all) hear(m)]);
  }

  List<String> queued() => [for (final m in wire.queue) '$m'];

  setUp(() async {
    mockNativeMic();
    wire.queue.clear();
    wire.sent.clear();
    built.clear();
    wire.fromOf = (to) => to == 'a' ? 'b' : 'a';
    a = newMember('a', []);
    b = newMember('b', []);
    // As the plugin does, every offer asks to receive both kinds.
    FakeJsepPc.modelOfferToReceive = true;
    for (final (svc, id) in [(a, 'a'), (b, 'b')]) {
      svc.debugCryptorFactory = FakeFrameCryptorFactory();
      svc.pcFactory = (_) async {
        final pc = _Pc('$id#${built.length}');
        built.add(pc);
        return pc;
      };
    }
    members = {'a': a, 'b': b};
    await a.startAudio('srv', 'vc');
    await b.startAudio('srv', 'vc');
    await a.setSframeKey(1, Uint8List(32));
    await b.setSframeKey(1, Uint8List(32));
  });

  tearDown(() async {
    FakeJsepPc.modelOfferToReceive = false;
    await a.closeAll();
    await b.closeAll();
  });

  Future<void> connect() async {
    await a.connectToPeer('b'); // the lower id dials
    await pump(wire, members);
    expectSettled();
    wire.sent.clear();
  }

  /// b's new microphone crossed a's camera; a's offer (the lower id) stands,
  /// and b's answer to it is on the wire with the microphone right behind.
  Future<void> cross() async {
    await b.updateNoiseSuppression(false);
    await a.startCamera();
    await burst();
    expect(queued(), ['b->a reneg_answer', 'b->a reneg_offer']);
  }

  for (final lag in [Duration.zero, const Duration(milliseconds: 15)]) {
    test(
        'the offer behind the answer is heard, '
        'its state event ${lag.inMilliseconds} ms late', () async {
      VoiceChannelService.crossedOfferWait = const Duration(milliseconds: 600);
      addTearDown(() => VoiceChannelService.crossedOfferWait =
          const Duration(seconds: 5));
      await connect();
      legOf('a').stateLag = lag;
      await cross();
      await burst();
      await pump(wire, members);
      expectSettled();
      // Long enough for an offer nobody answered to go once more.
      await Future<void>.delayed(const Duration(milliseconds: 800));
      expect(wire.sent.where((m) => m.type == 'reneg_offer'), hasLength(3));
    });
  }

  test('so is one behind the answer to an offer that crossed nothing',
      () async {
    await connect();
    legOf('b').remoteTakes = const Duration(milliseconds: 30);
    await b.updateNoiseSuppression(false);
    await burst();
    await a.updateNoiseSuppression(false);
    expect(queued(), ['a->b reneg_answer', 'a->b reneg_offer']);
    await burst();
    await pump(wire, members);
    // By the ids a's offer would win: b took nothing back for it.
    expect(legOf('b').rollbacks, 0);
    expectSettled();
  });

  test('so is one behind the first answer of a leg', () async {
    await a.connectToPeer('b');
    await burst();
    await b.updateNoiseSuppression(false);
    expect(queued(), ['b->a sdp_answer', 'b->a reneg_offer']);
    legOf('a').remoteTakes = const Duration(milliseconds: 30);
    await burst();
    await pump(wire, members);
    expectSettled();
  });

  test('a change of ours that waited goes out after it', () async {
    await connect();
    await cross();
    legOf('a').remoteTakes = const Duration(milliseconds: 300);
    final applying = burst();
    await Future<void>.delayed(const Duration(milliseconds: 5));
    await a.updateNoiseSuppression(false);
    expect(queued(), isEmpty, reason: 'the answer is not applied yet');
    await applying;
    await pump(wire, members);
    expectSettled();
    expect(wire.sent.where((m) => m.from == 'a' && m.type == 'reneg_offer'),
        hasLength(2));
    expect(legOf('a').rollbacks + legOf('b').rollbacks, 1,
        reason: 'only the crossing one was taken back');
  });

  test('of two that wait only the newest is answered', () async {
    await connect();
    await cross();
    // An earlier offer of b's, which opened no section yet.
    wire.queue.insert(
        1,
        WireMsg('b', 'a', 'reneg_offer',
            jsonEncode({'sdp': 'v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\n'})));
    wire.sent.clear();
    await burst();
    await pump(wire, members);
    expectSettled();
    expect(wire.sent.where((m) => m.from == 'a' && m.type == 'reneg_answer'),
        hasLength(1));
  });

  test('one that waited for a leg replaced meanwhile is not for the new one',
      () async {
    await connect();
    await b.updateNoiseSuppression(false);
    await burst();
    await a.updateNoiseSuppression(false);
    final gate = legOf('b').remoteGate = Completer<void>();
    final applying = burst().catchError((_) {});
    await Future<void>.delayed(const Duration(milliseconds: 10));
    await a.closePeer('b');
    await a.connectToPeer('b');
    await pump(wire, members);
    expectSettled();
    wire.sent.clear();
    gate.complete();
    await applying;
    await pump(wire, members);
    expect(wire.sent.where((m) => m.type == 'reneg_answer'), isEmpty);
    expectSettled();
  });

  test('an answer that cannot be applied takes no offer with it', () async {
    await connect();
    await b.updateNoiseSuppression(false);
    await burst();
    await a.updateNoiseSuppression(false);
    legOf('b').refuseAnswer = true;
    final [answer, offer] = List.of(wire.queue);
    wire.queue.clear();
    await Future.wait([hear(answer).catchError((_) {}), hear(offer)]);
    await pump(wire, members);
    expectSettled();
  });

  /// What a 0.16.0 end does with the offer behind our answer: it drops it.
  test('a released winner that drops the next offer hears it once more',
      () async {
    VoiceChannelService.crossedOfferWait = const Duration(milliseconds: 600);
    addTearDown(() => VoiceChannelService.crossedOfferWait =
        const Duration(seconds: 5));
    await connect();
    await cross();
    wire.queue.removeLast();
    await pump(wire, members);
    expect(heard('b'), isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 600));
    await pump(wire, members);
    expectSettled();
    final offers = wire.sent.where((m) => m.type == 'reneg_offer').length;
    await Future<void>.delayed(const Duration(milliseconds: 900));
    expect(wire.sent.where((m) => m.type == 'reneg_offer'), hasLength(offers));
  });

  test('a released dialer that drops the offer behind our first answer too',
      () async {
    VoiceChannelService.crossedOfferWait = const Duration(milliseconds: 600);
    addTearDown(() => VoiceChannelService.crossedOfferWait =
        const Duration(seconds: 5));
    await b.startCamera();
    await a.connectToPeer('b');
    await burst();
    expect(queued(), ['b->a sdp_answer', 'b->a reneg_offer']);
    wire.queue.removeLast();
    await pump(wire, members);
    expect(heard('b'), isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 600));
    await pump(wire, members);
    expectSettled();
  });

  test('only the end whose offer stands ever restarts ICE', () {
    // Else a restart taken back with its offer would be owed, as in a call.
    for (final (x, y) in [('a', 'b'), ('b', 'a')]) {
      expect(shouldInitiateIceRepair(x, y), x.compareTo(y) < 0);
    }
  });
}

/// A connection whose remote descriptions take their time, and whose cached
/// state follows the engine's by [stateLag], as the plugin's event does.
class _Pc extends FakeJsepPc {
  _Pc(super.name);

  Duration? remoteTakes;
  Completer<void>? remoteGate;
  Duration stateLag = Duration.zero;
  bool refuseAnswer = false;
  int rollbacks = 0;
  RTCSignalingState? _cached;

  /// What the engine says.
  RTCSignalingState? get now => super.signalingState;

  @override
  RTCSignalingState? get signalingState => _cached ?? super.signalingState;

  @override
  Future<RTCSignalingState?> getSignalingState() async {
    _cached = null;
    return now;
  }

  @override
  Future<void> setRemoteDescription(RTCSessionDescription d) async {
    if (remoteTakes != null) await Future<void>.delayed(remoteTakes!);
    await remoteGate?.future;
    if (refuseAnswer && d.type == 'answer') {
      refuseAnswer = false;
      throw StateError('$name: answer');
    }
    final before = signalingState;
    await super.setRemoteDescription(d);
    if (stateLag == Duration.zero) return;
    _cached = before;
    Timer(stateLag, () => _cached = null);
  }

  @override
  Future<void> setLocalDescription(RTCSessionDescription d) {
    if (d.type == 'rollback') rollbacks++;
    return super.setLocalDescription(d);
  }
}
