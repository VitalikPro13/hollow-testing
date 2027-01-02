/// How the two ends of a 1:1 call settle two re-offers that cross on the way.
///
/// The offer whose session id is lower stands ([ourOfferStands]); the other end
/// takes its own back, answers, and offers again what it had changed. A released
/// build up to 0.16.0 knows none of this: it drops its own offer, answers ours
/// after 1.2 s and never offers its change again, so against one our offer
/// always stands and we ask for what it lost. Every voice description names
/// [kSettlesGlareMark] as its session name, which libwebrtc and those builds
/// ignore; the node re-sends only `call_id` and `sdp`, so the SDP carries it.
library;

import 'sdp_sections.dart';
import 'share_sframe.dart'
    show sdpSessionName, setSdpSessionName, shareSdpSessionId;

const String kSettlesGlareMark = 'hollow-reneg1';

String markSettlesGlare(String sdp) =>
    setSdpSessionName(sdp, kSettlesGlareMark);

/// Whether the sender of [sdp] settles crossing re-offers as we do.
bool sdpSettlesGlare(String sdp) => sdpSessionName(sdp) == kSettlesGlareMark;

/// Whether our open offer, of session [ours], stands against the peer's crossing
/// offer [sdp]. Both ends compare the same two random `o=` ids, as text, so they
/// agree with no id of a person involved (one end may know only a device).
/// Equal ids are a copy of ours: both stand, which costs only the copier's call.
/// Two builds that carry the mark must judge alike: another rule is another mark.
bool ourOfferStands(String? ours, String sdp) =>
    !sdpSettlesGlare(sdp) ||
    (int.tryParse(ours ?? '') ?? 0) <= (int.tryParse(shareSdpSessionId(sdp) ?? '') ?? 0);

/// Which of audio and video [sdp]'s sender sends.
Set<String> sdpSentKinds(String sdp) => {
      for (final s in sdpMediaSections(sdp))
        if (s.live && s.sends && (s.kind == 'audio' || s.kind == 'video'))
          s.kind,
    };
