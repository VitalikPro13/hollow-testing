import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:hollow/src/core/providers/call_provider.dart';
import 'package:hollow/src/core/providers/settings_provider.dart';
import 'package:hollow/src/core/providers/voice_channel_provider.dart';
import 'package:hollow/src/core/services/voice_service.dart' show iceUfragOf;

/// Both ends of a live DM call, or the two members of a voice channel
/// (`room: true`), changing something at the same moment, round after round,
/// and each end measuring when the other's change reached it.
///
/// `glare_start` (`role` a or b, `rounds`, `camera` = part of the name of a
/// VIRTUAL camera, `mic_lag_ms`) arms the rounds and answers at once. In a
/// call, rounds 24 and 25 cross an ICE restart with a microphone switch. Both
/// peers must run on one clock: a round starts at the same wall-clock moment on
/// both. `glare_report` waits for the last round and fails when a change did
/// not arrive within `within_ms`.
///
/// A microphone change is the noise suppression switch, which captures the
/// SAME device again through the app's own path: pick a virtual microphone
/// with `audio_device` before the call.
class ProbeCallGlare {
  static const _ops = {'glare_start', 'glare_report'};
  static bool has(String op) => _ops.contains(op);

  static const _round = Duration(milliseconds: 5000);
  static const _watch = Duration(milliseconds: 2800);

  Future<void>? _run;
  final _rows = <Map<String, Object?>>[];
  int _t0 = 0;
  Object? _failed;
  bool _room = false;

  /// What `a` and `b` change in round [k]; the two crossings of a microphone
  /// with a camera come five times as often as the rest.
  static (String, String) _plan(int k) => switch (k < 24 ? k % 12 : k) {
        24 => ('ice', 'mic'),
        25 => ('mic', 'ice'),
        10 => ('mic', 'mic'),
        11 => ('camera', 'camera'),
        final n => n.isEven ? ('mic', 'camera') : ('camera', 'mic'),
      };

  Future<String> op(String op, ProviderContainer c, Map<String, dynamic> step,
      Map<String, dynamic> extra) async {
    if (op == 'glare_report') {
      await _run;
      extra['rounds'] = _rows;
      if (_failed != null) throw StateError('glare rounds stopped: $_failed');
      final within = step['within_ms'] as int? ?? 2500;
      final bad = [
        for (final r in _rows)
          if (r['ms'] == null || (r['ms']! as int) > within || r['kept'] != true)
            r,
      ];
      final text = 'glare t0=$_t0 rounds=${_rows.length} bad=${bad.length} '
          '${_rows.map((r) => '${r['k']}:${r['ours']}x${r['theirs']}=${r['ms']}'
              '${r['kept'] == true ? '' : '!'}').join(' ')}';
      if (bad.isNotEmpty) throw StateError(text);
      return text;
    }
    _room = step['room'] == true;
    final want = '${step['camera'] ?? 'OBS Virtual Camera'}';
    final cameras = [
      for (final d in await navigator.mediaDevices.enumerateDevices())
        if (d.kind == 'videoinput') d,
    ];
    final camera = cameras.where((d) => d.label.contains(want)).firstOrNull;
    if (camera == null) {
      throw StateError('glare_start: no camera named like "$want" among '
          '${cameras.map((d) => d.label).join(' | ')}');
    }
    await c.read(cameraDeviceProvider.notifier).setDevice(camera.deviceId);
    final now = DateTime.now().millisecondsSinceEpoch;
    _t0 = ((now + 8000) ~/ 20000 + 1) * 20000;
    _rows.clear();
    _failed = null;
    _run = _rounds(c, step['role'] == 'a', step['rounds'] as int? ?? 24,
            [for (final v in step['mic_lag_ms'] as List? ?? const [0]) v as int])
        .catchError((Object e) => _failed = e);
    return 'glare_start t0=$_t0 camera=${camera.label}';
  }

  Future<void> _until(int epochMs) => Future<void>.delayed(Duration(
      milliseconds: epochMs - DateTime.now().millisecondsSinceEpoch));

  Future<void> _rounds(
      ProviderContainer c, bool isA, int rounds, List<int> lags) async {
    for (var k = 0; k < rounds; k++) {
      final (a, b) = _plan(k);
      final (ours, theirs) = isA ? (a, b) : (b, a);
      final at = _t0 + k * _round.inMilliseconds;
      await _until(at - 150);
      final before = await _inbound(c);
      await _until(at + (ours == 'mic' ? lags[k % lags.length] : 0));
      unawaited(_change(c, ours));
      int? took;
      while (DateTime.now().millisecondsSinceEpoch < at + _watch.inMilliseconds) {
        if (took == null && _arrived(before, await _inbound(c), theirs)) {
          took = DateTime.now().millisecondsSinceEpoch - at;
        }
        await Future<void>.delayed(const Duration(milliseconds: 60));
      }
      final late = await _inbound(c);
      await Future<void>.delayed(const Duration(milliseconds: 500));
      final last = await _inbound(c);
      _rows.add({
        'k': k,
        'ours': ours,
        'theirs': theirs,
        'ms': took,
        // Sound always, the other's picture while its camera is on.
        'kept': _grew(late, last, 'audio') &&
            (theirs != 'camera' || _grew(late, last, 'video')),
      });
      // Cameras go off one after the other, so the next round turns them on.
      await _until(at + (isA ? 3500 : 4200));
      if (_room
          ? c.read(voiceChannelProvider).isCameraOn
          : c.read(callProvider).isVideoEnabled) {
        await _camera(c, false);
      }
    }
  }

  Future<void> _camera(ProviderContainer c, bool on) => _room
      ? c.read(voiceChannelProvider.notifier).setCamera(on)
      : c.read(callProvider.notifier).setVideo(on);

  RTCPeerConnection? _pc(ProviderContainer c) {
    if (!_room) return c.read(callProvider.notifier).voiceService?.peerConnection;
    final svc = c.read(voiceChannelProvider.notifier).service;
    final peer = svc?.connectedPeerIds.firstOrNull;
    return peer == null ? null : svc!.pcFor(peer);
  }

  Future<void> _change(ProviderContainer c, String what) async {
    if (what == 'camera') return _camera(c, true);
    if (what == 'ice') {
      final svc = c.read(callProvider.notifier).voiceService!;
      try {
        (svc as dynamic).restartIceNextOffer();
      } on NoSuchMethodError {
        // The probe also runs over the 0.16.0 call code.
        await svc.peerConnection!.restartIce();
      }
      svc.onMicResent?.call();
      return;
    }
    await c.read(voiceChainSettingsProvider.notifier).edit(
        (s) => s.copyWith(ns: s.ns.copyWith(on: !s.ns.on)));
  }

  /// By section of the far side, how much of its sound or picture was opened:
  /// both counters stand after the decryptor. And its ICE credentials.
  Future<Map<(String, String), num>> _inbound(ProviderContainer c) async {
    final pc = _pc(c);
    final remote = (await pc?.getRemoteDescription())?.sdp;
    return {
        ('ice', '${remote == null ? null : iceUfragOf(remote)}'): 1,
        for (final r in await pc?.getStats() ?? const <StatsReport>[])
          if (r.type == 'inbound-rtp')
            ('${r.values['kind']}', '${r.values['mid']}/${r.values['ssrc']}'):
                (r.values[r.values['kind'] == 'video'
                        ? 'framesDecoded'
                        : 'jitterBufferEmittedCount'] as num?) ??
                    0,
      };
  }

  /// A new microphone is a voice not heard before, an ICE restart a name not
  /// seen before; a camera is any picture that moves on.
  bool _arrived(Map<(String, String), num> before,
          Map<(String, String), num> now, String theirs) =>
      theirs != 'camera'
          ? now.entries.any((e) =>
              e.key.$1 == (theirs == 'ice' ? 'ice' : 'audio') && !before.containsKey(e.key) && e.value > 0)
          : _grew(before, now, 'video');

  bool _grew(Map<(String, String), num> before, Map<(String, String), num> now,
          String kind) =>
      now.entries
          .any((e) => e.key.$1 == kind && e.value > (before[e.key] ?? 0));
}
