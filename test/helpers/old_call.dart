import 'dart:async';
import 'dart:convert';

import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:hollow/src/core/services/mic_swap.dart';

import 'fake_jsep.dart';

/// One end of a 1:1 call as 0.15.1 to 0.16.0 settle a re-offer (the tag's
/// `call_provider.dart` and `voice_service.dart`, by hand): an offer that meets
/// its own open one fails, its own is rolled back with it, and 1.2 s later the
/// received one is answered, at most twice in a row. What its own offer
/// carried is never offered again by itself.
class OldCall {
  OldCall(this.pc, this.send);

  final FakeJsepPc pc;
  final void Function(String type, String payload) send;

  final _sections = RetiredSections();
  final Map<String, FakeJsepTrack> _tracks = {};
  static int _made = 0;
  bool _busy = false;
  bool _due = false;
  int _attempts = 0;
  Timer? _dueTimer;
  String? _queued;
  bool over = false;

  /// Sends a track again whose section the far end stopped, as builds since
  /// 0.15.2 do.
  bool heals = true;

  String? trackOf(String kind) => _tracks[kind]?.id;

  bool get _stable =>
      pc.signalingState == RTCSignalingState.RTCSignalingStateStable;

  Future<void> _put(String kind) => pc.addTrack(
      _tracks[kind] = FakeJsepTrack('old-$kind-${_made++}', kind: kind));

  /// The first description of a call; [offer] null = this end calls.
  Future<String> start(String? offer) async {
    await _put('audio');
    if (offer != null) {
      await pc.setRemoteDescription(RTCSessionDescription(offer, 'offer'));
    }
    final d = offer == null ? await pc.createOffer() : await pc.createAnswer();
    await pc.setLocalDescription(d);
    return d.sdp!;
  }

  Future<void> accept(String answer) =>
      pc.setRemoteDescription(RTCSessionDescription(answer, 'answer'));

  Future<void> change(String kind) async {
    for (final s in await pc.getSenders()) {
      if (s.track?.kind != kind) continue;
      _sections.retired.add(s.senderId);
      await pc.removeTrack(s);
    }
    await _put(kind);
    await offer();
  }

  Future<void> offer({bool force = false}) async {
    if (over) return;
    if (_busy || !force && !_stable) {
      _due = true;
      _dueTimer ??= Timer(const Duration(seconds: 2), () {
        _dueTimer = null;
        _drainDue(force: true);
      });
      return;
    }
    _busy = true;
    try {
      await stopRetiredSections(pc, _sections, () => _stable);
      final d = await pc.createOffer();
      await pc.setLocalDescription(d);
      send('sdp_offer', jsonEncode({'call_id': 'c1', 'sdp': d.sdp}));
    } finally {
      _busy = false;
    }
  }

  void _drainDue({bool force = false}) {
    if (!_due || !force && !_stable) return;
    _due = false;
    _dueTimer?.cancel();
    _dueTimer = null;
    unawaited(offer(force: force));
  }

  void _drainQueued() {
    final payload = _queued;
    if (payload == null || _busy) return;
    _queued = null;
    unawaited(hear('sdp_offer', payload));
  }

  Future<void> hear(String type, String payload) async {
    if (over) return;
    if (type != 'sdp_offer' && type != 'sdp_answer') return;
    final sdp = (jsonDecode(payload) as Map)['sdp'] as String?;
    if (type == 'sdp_answer') {
      try {
        await accept(sdp!);
      } catch (_) {
        return;
      }
      _healSoon();
      _drainQueued();
      _drainDue();
      return;
    }
    if (_busy) {
      _queued = payload;
      Timer(const Duration(seconds: 2), _drainQueued);
      return;
    }
    _busy = true;
    var answered = false;
    try {
      await pc.setRemoteDescription(RTCSessionDescription(sdp, 'offer'));
      final answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      send('sdp_answer', jsonEncode({'call_id': 'c1', 'sdp': answer.sdp}));
      answered = true;
      _healSoon();
    } catch (_) {
      try {
        await pc.setLocalDescription(RTCSessionDescription('', 'rollback'));
      } catch (_) {}
    } finally {
      _busy = false;
    }
    if (answered) {
      _attempts = 0;
      _drainQueued();
      _drainDue();
    } else if (_attempts < 2) {
      _attempts++;
      Timer(const Duration(milliseconds: 1200), () => hear(type, payload));
    }
  }

  void _healSoon() => unawaited(() async {
        for (final track in heals ? [..._tracks.values] : const []) {
          final loss = await sectionLost(pc, track);
          if (loss == null || over) continue;
          if (loss.stale != null) await pc.removeTrack(loss.stale!);
          await pc.addTrack(track);
          await offer();
        }
      }());

  void end() {
    over = true;
    _dueTimer?.cancel();
  }
}
