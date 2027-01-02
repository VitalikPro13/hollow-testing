//! The `name_color` profile field (#140): the colour, or the 2-3 colour gradient, a
//! person picks for their own name.
//!
//! The field sits OUTSIDE `hollow-profile2` (folding it in would break the profile
//! signature against every shipped client) and carries its OWN master signature over
//! (master, the profile's `updated_at`, that profile's own signature, value), REQUIRED
//! at every ingest, `""` included: a relay or forwarder can neither rewrite nor strip
//! it, nor move it onto another profile, and a refused field PRESERVES what we stored.
//! [`gated`] is the one ingest gate and [`stored_form`] decides what a signed value is
//! kept as.
//!
//! WHEN the value was chosen rides in a third field ([`ChosenAt`]), since the pair is a
//! released format with no room for it. Every device of a person signs the colour it holds
//! for whichever edit it holds, so without a date a device that missed a change would sign
//! the old colour for a newer edit and bring it back. A dated choice gives way only to a
//! later one; a value without a date (0.16.0 and older) lands only on a row that holds no
//! date, so a person with nothing but old apps still changes their colour
//! (`MessageStore::set_name_color`). Stripping the date off a copy gains nothing: the value
//! then ranks below every dated one.
//!
//! Grammar, version 1: `1:` then one to three stops of six LOWERCASE hex digits, comma
//! separated (`1:ff8800`, `1:ff8800,00aaff,7755ff`). Anything else the owner signed
//! (a later version, any shape, any size) is kept as `""`, the hashed colour: the owner
//! has moved on from the colour we hold. Motion, when it comes, belongs in a field of
//! its own, with this one kept as its static fallback.

use super::types::ChosenAt;
use crate::identity::native_identity::NativeKeypair;

/// Stops a version 1 gradient may hold.
pub(crate) const MAX_STOPS: usize = 3;

/// Domain of the field signature, distinct from every other profile signature.
const SIG_DOMAIN: &str = "hollow-name-color1";

/// Domain of the signature over when the colour was chosen.
const AT_DOMAIN: &str = "hollow-name-color-at1";

/// Largest signed value kept verbatim so a `ProfileRelay` can carry it on. A version 1
/// field is at most 23 bytes; this leaves room for a later format, and anything longer
/// is stored (as its [`stored_form`]) but never relayed.
pub(crate) const RELAY_MAX: usize = 256;

/// The stops of a version 1 field, or `None` when `s` is not one in its single
/// canonical spelling.
pub(crate) fn parse_v1(s: &str) -> Option<Vec<[u8; 3]>> {
    let body = s.strip_prefix("1:")?;
    let mut stops = Vec::with_capacity(MAX_STOPS);
    for part in body.split(',') {
        if stops.len() == MAX_STOPS {
            return None;
        }
        stops.push(parse_stop(part)?);
    }
    Some(stops)
}

fn parse_stop(part: &str) -> Option<[u8; 3]> {
    let b = part.as_bytes();
    if b.len() != 6 || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&part[i..i + 2], 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

/// The canonical version 1 field for `stops`, or `None` for an empty or oversized list.
/// Dart builds our own field; this pins the same spelling from the Rust side.
#[cfg(test)]
pub(crate) fn encode_v1(stops: &[[u8; 3]]) -> Option<String> {
    if stops.is_empty() || stops.len() > MAX_STOPS {
        return None;
    }
    let parts: Vec<String> = stops.iter().map(hex::encode).collect();
    Some(format!("1:{}", parts.join(",")))
}

/// What a field its owner SIGNED is stored as: a version 1 value exactly, anything
/// else `""`. Only these two shapes are ever stored, so nothing else is capped.
pub(crate) fn stored_form(raw: &str) -> String {
    if parse_v1(raw).is_some() { raw.to_string() } else { String::new() }
}

/// Whether our own UI may publish `value`: a clear or a canonical version 1 field.
pub(crate) fn valid_own(value: &str) -> bool {
    value.is_empty() || parse_v1(value).is_some()
}

/// The bytes the field signature covers ([`super::signed_field`]). `profile_sig` is the
/// `hollow-profile2` signature of the profile the colour rides with.
#[cfg(test)]
pub(crate) fn sig_payload(master: &str, updated_at: i64, profile_sig: &str, value: &str) -> Vec<u8> {
    super::signed_field::payload(SIG_DOMAIN, master, updated_at, profile_sig, value)
}

/// Sign OUR field for the announce stamped `updated_at` whose profile signature is
/// `profile_sig`. `None` for an absent field or an unsigned profile (which no receiver
/// stores anyway).
pub(crate) fn sign(
    master_keypair: &NativeKeypair,
    master: &str,
    updated_at: i64,
    profile_sig: Option<&str>,
    value: Option<&str>,
) -> Option<String> {
    Some(super::signed_field::sign(SIG_DOMAIN, master_keypair, master, updated_at, profile_sig?, value?))
}

/// `true` = `value` is the field `master` itself signed for the profile stamped
/// `updated_at` and signed `profile_sig`.
pub(crate) fn verify(
    master: &str,
    updated_at: i64,
    profile_sig: &str,
    value: &str,
    sig_b64: Option<&str>,
    pk_b64: Option<&str>,
) -> bool {
    super::signed_field::verify(SIG_DOMAIN, master, updated_at, profile_sig, value, sig_b64, pk_b64)
}

/// The words the date's signature covers. The value is among them, or a date could be moved
/// onto the other colour signed for the same profile; `at` is a number, so its first `:`
/// ends it.
fn dated_words(at: i64, value: &str) -> String {
    format!("{at}:{value}")
}

/// The colour field of a profile as it arrived, nothing of it checked.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Received<'a> {
    pub value: Option<&'a str>,
    pub sig: Option<&'a str>,
    pub chosen: Option<&'a ChosenAt>,
}

/// The colour field of a profile we send: value, signature, date.
pub(crate) type Sent = (Option<String>, Option<String>, Option<Box<ChosenAt>>);

/// OUR field (`StoredProfile::name_color_to_announce`) for the profile stamped `updated_at`
/// and signed `profile_sig`. A colour from before dates goes out without one.
pub(crate) fn own_field(
    kp: &NativeKeypair,
    master: &str,
    updated_at: i64,
    profile_sig: Option<&str>,
    field: Option<(&str, Option<i64>)>,
) -> Sent {
    let (Some((value, at)), Some(profile_sig)) = (field, profile_sig) else {
        return (None, None, None);
    };
    let chosen = at.map(|at| {
        let sig = super::signed_field::sign(AT_DOMAIN, kp, master, updated_at, profile_sig, &dated_words(at, value));
        Box::new(ChosenAt { at, sig })
    });
    (Some(value.to_string()), sign(kp, master, updated_at, Some(profile_sig), Some(value)), chosen)
}

/// Masters already complained about once, so a reconnect storm is one log line.
fn complaints() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

fn refuse<T>(master: &str, why: &str) -> Option<T> {
    if let Ok(mut seen) = complaints().lock()
        && seen.insert(master.to_string())
    {
        hollow_log!("[HOLLOW-SECURITY] REFUSED the name colour field of {master}: {why}; keeping what we stored");
    }
    None
}

/// A received field that passed [`gated`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gated<'a> {
    /// What this build stores and shows ([`stored_form`]).
    pub shown: String,
    /// The exact value the signature covers, kept so a `ProfileRelay` can carry it on;
    /// `None` past [`RELAY_MAX`].
    pub signed: Option<&'a str>,
    pub sig: &'a str,
    /// When it was chosen, `None` from an app that does not say.
    pub chosen: Option<&'a ChosenAt>,
}

impl Gated<'_> {
    fn signed_for<'b>(&'b self, profile_sig: &'b str) -> crate::storage::SignedField<'b> {
        crate::storage::SignedField { sig: self.sig, value: self.signed, profile_sig }
    }

    /// Write it onto `master`'s row if that holds the very profile it was gated for.
    /// Returns whether it landed.
    pub(crate) fn keep(&self, store: &crate::storage::MessageStore, master: &str, updated_at: i64, profile_sig: &str) -> bool {
        store
            .set_name_color(master, &self.shown, Some((self.signed_for(profile_sig), self.chosen)), updated_at)
            .unwrap_or(false)
    }
}

/// The ONE ingest gate for a received `name_color` (wiki `security_write_gates.md`).
/// `profile_sig` and `profile_pk` are the signature and key the profile itself
/// verified under.
///
/// Returns what to store, `None` = PRESERVE. Absent in, absent out; no valid master
/// signature over exactly this value, stamp and profile, or a date that is unsigned or later
/// than the profile: refused, which preserves and never clears. The caller writes it only
/// onto the row holding that very profile ([`Gated::keep`]), so an older or a sibling
/// profile never lands it.
pub(crate) fn gated<'a>(
    master: &str,
    updated_at: i64,
    profile_sig: &str,
    profile_pk: &str,
    field: Received<'a>,
) -> Option<Gated<'a>> {
    field.value?;
    verified(master, updated_at, profile_sig, profile_pk, field)
        .or_else(|| refuse(master, "no valid signature over it or its date"))
}

fn verified<'a>(master: &str, updated_at: i64, profile_sig: &str, profile_pk: &str, field: Received<'a>) -> Option<Gated<'a>> {
    let (raw, sig) = (field.value?, field.sig?);
    let dated = |c: &ChosenAt| {
        c.at <= updated_at
            && super::signed_field::verify(
                AT_DOMAIN, master, updated_at, profile_sig, &dated_words(c.at, raw), Some(&c.sig), Some(profile_pk),
            )
    };
    if !verify(master, updated_at, profile_sig, raw, Some(sig), Some(profile_pk)) || !field.chosen.is_none_or(dated) {
        return None;
    }
    Some(Gated { shown: stored_form(raw), signed: (raw.len() <= RELAY_MAX).then_some(raw), sig, chosen: field.chosen })
}

/// The colour a `ProfileRelay` of the stored `profile` may carry: exactly what its owner
/// signed for it, a later version's raw value included, so a relay-only receiver clears as
/// a direct one does. One held over from an older profile, or past [`RELAY_MAX`], is left
/// out, which receivers read as absent.
pub(crate) fn relayable(
    profile: &crate::storage::messages::StoredProfile,
    master: &str,
    profile_sig: &str,
    profile_pk: &str,
) -> Sent {
    let chosen = profile
        .name_color_at
        .map(|at| ChosenAt { at, sig: profile.name_color_at_sig.clone().unwrap_or_default() });
    let field = Received {
        value: profile.name_color_signed.as_deref(),
        sig: profile.name_color_sig.as_deref(),
        chosen: chosen.as_ref(),
    };
    match verified(master, profile.updated_at, profile_sig, profile_pk, field) {
        Some(_) => (field.value.map(str::to_string), field.sig.map(str::to_string), chosen.map(Box::new)),
        None => (None, None, None),
    }
}

/// Our own colour from another device of ours, onto our row: this device never heard of
/// one, or the sibling's was chosen later.
pub(crate) fn adopt(store: &crate::storage::MessageStore, master: &str, sent: &super::profile_background::FromSibling<'_>) {
    if let Some(c) = gated(master, sent.updated_at, sent.profile_sig, sent.profile_pk, sent.name_color) {
        let _ = store.adopt_name_color(master, &c.shown, (c.signed_for(sent.profile_sig), c.chosen), sent.updated_at);
    }
}

/// Whether the sibling that sent `theirs` has missed the choice in our own row `ours`. Only
/// a dated choice is handed on: a sibling could not tell another one from its own.
pub(crate) fn missed_ours(ours: &crate::storage::messages::StoredProfile, theirs: Received<'_>) -> bool {
    match (ours.name_color_to_announce(), theirs.chosen) {
        (Some((_, Some(at))), Some(chosen)) => chosen.at < at,
        (Some((value, Some(_))), None) => theirs.value != Some(value),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn keys(seed: u8) -> (NativeKeypair, String, String) {
        let kp = NativeKeypair::from_secret_bytes(&[seed; 32]);
        let id = kp.peer_id();
        let pk = base64::engine::general_purpose::STANDARD.encode(kp.public_key_protobuf());
        (kp, id, pk)
    }

    #[test]
    fn name_color_v1_grammar_is_strict_and_canonical() {
        assert_eq!(parse_v1("1:ff8800"), Some(vec![[0xff, 0x88, 0x00]]));
        assert_eq!(
            parse_v1("1:ff8800,00aaff,7755ff"),
            Some(vec![[0xff, 0x88, 0x00], [0x00, 0xaa, 0xff], [0x77, 0x55, 0xff]]),
        );
        for bad in [
            "", "1:", "1:,", "1:ff8800,", "1:,ff8800", "1:FF8800", "1:ff880", "1:ff88000",
            "1:gg8800", "1: ff8800", "1:ff8800 ", "1:ff8800,00aaff,7755ff,000000", "01:ff8800",
            "ff8800", "#ff8800", "1;ff8800", "1:ff8800;00aaff", "1:+f8800", "1:ff8800\n",
            "1:ff8800,,00aaff", "1:ｆｆ8800",
        ] {
            assert_eq!(parse_v1(bad), None, "{bad:?} must not parse");
        }
        assert_eq!(encode_v1(&[[0xff, 0x88, 0x00], [0, 0xaa, 0xff]]).as_deref(), Some("1:ff8800,00aaff"));
        assert_eq!(encode_v1(&[]), None);
        assert_eq!(encode_v1(&[[0, 0, 0]; 4]), None);
        let round = encode_v1(&[[1, 2, 3], [4, 5, 6], [7, 8, 9]]).unwrap();
        assert_eq!(parse_v1(&round), Some(vec![[1, 2, 3], [4, 5, 6], [7, 8, 9]]));
    }

    #[test]
    fn name_color_signed_values_are_stored_as_v1_or_a_clear() {
        assert_eq!(stored_form(""), "", "an empty field is a clear");
        assert_eq!(stored_form("1:ff8800,00aaff"), "1:ff8800,00aaff");
        // Anything else its owner signed is the owner's newer look (or a mistake): the
        // hashed colour, never the stale one we held and never stored as received.
        let long = format!("2:{}", "ab".repeat(400));
        for other in [
            "2:anything", "17:a,b,c", "999:x", "2:wave 1.5s ff2200,00aaff", "2:", "0:ff8800", "x:ff8800",
            "1:FF8800", "1:ff8800,", "garbage", "2:\u{7f}", "2:é", "1:ff8800,00aaff,7755ff,000000", &long,
        ] {
            assert_eq!(stored_form(other), "", "{other:?}");
        }
        assert!(valid_own("") && valid_own("1:000000") && !valid_own("2:x") && !valid_own("1:FFFFFF"));
    }

    /// Two profile signatures at one stamp, as two of the owner's devices could mint.
    const PS: &str = "cHJvZmlsZS1h";
    const PS2: &str = "cHJvZmlsZS1i";

    #[test]
    fn name_color_signature_binds_master_stamp_profile_and_value() {
        let (kp, id, pk) = keys(0x41);
        let sig = sign(&kp, &id, 1_000, Some(PS), Some("1:ff8800")).unwrap();
        assert!(verify(&id, 1_000, PS, "1:ff8800", Some(&sig), Some(&pk)));
        assert!(!verify(&id, 1_001, PS, "1:ff8800", Some(&sig), Some(&pk)), "another stamp");
        assert!(!verify(&id, 1_000, PS2, "1:ff8800", Some(&sig), Some(&pk)), "another profile at the same stamp");
        assert!(!verify(&id, 1_000, "", "1:ff8800", Some(&sig), Some(&pk)), "no profile");
        assert!(!verify(&id, 1_000, PS, "1:ff8801", Some(&sig), Some(&pk)), "another value");
        assert!(!verify(&id, 1_000, PS, "", Some(&sig), Some(&pk)), "a strip to a clear");
        assert!(!verify(&id, 1_000, PS, "1:ff8800", None, Some(&pk)), "no signature");
        assert!(!verify(&id, 1_000, PS, "1:ff8800", Some(&sig), None), "no key");
        assert!(!verify(&id, 1_000, PS, "1:ff8800", Some("%%"), Some(&pk)), "not base64");
        // A real signature by somebody else, over this master's field.
        let (other, _, other_pk) = keys(0x42);
        let forged =
            base64::engine::general_purpose::STANDARD.encode(other.sign(&sig_payload(&id, 1_000, PS, "1:ff8800")));
        assert!(!verify(&id, 1_000, PS, "1:ff8800", Some(&forged), Some(&other_pk)), "a key that is not the master's");
        assert!(!verify(&id, 1_000, PS, "1:ff8800", Some(&forged), Some(&pk)), "the master's key, another's signature");
        // Segments are length-prefixed: moving bytes between profile and value breaks it.
        assert_ne!(sig_payload(&id, 1, "ab", "c"), sig_payload(&id, 1, "a", "bc"));
        // Domain separation: the support-credential signature never stands in.
        assert_ne!(sig_payload(&id, 1_000, PS, "x"), crate::node::support_creds::support_creds_sig_message(&id, 1_000, "x"));
        assert!(sign(&kp, &id, 1, Some(PS), None).is_none());
        assert!(sign(&kp, &id, 1, None, Some("1:ff8800")).is_none(), "an unsigned profile carries no colour");
    }

    #[test]
    fn name_color_signature_payload_is_pinned() {
        // Pinned: a change here strands every stored and in-flight signature.
        let payload =
            String::from_utf8(sig_payload("12D3KooWTest", 1_700_000_000_000, "cHJvZmlsZQ==", "1:ff8800,00aaff")).unwrap();
        assert_eq!(payload, "hollow-name-color1:241fc7937c90a0d2744c6379b5ef4e9d44d78132c75c54436cb10dd577c38e30");
    }

    #[test]
    fn name_color_gate_refuses_unsigned_and_forged_and_clears_on_any_signed_other() {
        let (kp, id, pk) = keys(0x43);
        let signed = |v: &str, at: i64| sign(&kp, &id, at, Some(PS), Some(v));
        let kept = |shown: &str, signed: Option<&str>| Some((shown.to_string(), signed.map(str::to_string)));
        let gated = |id: &str, at: i64, ps: &str, value: Option<&str>, sig: Option<&str>, pk: Option<&str>| {
            super::gated(id, at, ps, pk.unwrap(), Received { value, sig, chosen: None })
                .map(|g| (g.shown, g.signed.map(str::to_string)))
        };
        assert_eq!(gated(&id, 5, PS, None, None, Some(&pk)), None, "absent stays absent");
        assert_eq!(
            gated(&id, 5, PS, Some("1:ff8800"), signed("1:ff8800", 5).as_deref(), Some(&pk)),
            kept("1:ff8800", Some("1:ff8800")),
        );
        assert_eq!(gated(&id, 5, PS, Some(""), signed("", 5).as_deref(), Some(&pk)), kept("", Some("")), "a signed clear");
        assert_eq!(gated(&id, 5, PS, Some(""), None, Some(&pk)), None, "an unsigned clear is a strip");
        assert_eq!(gated(&id, 5, PS, Some("1:ff8800"), None, Some(&pk)), None, "unsigned");
        assert_eq!(gated(&id, 5, PS, Some("1:00ff00"), signed("1:ff8800", 5).as_deref(), Some(&pk)), None, "rewritten");
        assert_eq!(gated(&id, 6, PS, Some("1:ff8800"), signed("1:ff8800", 5).as_deref(), Some(&pk)), None, "re-stamped");
        assert_eq!(
            gated(&id, 5, PS2, Some("1:ff8800"), signed("1:ff8800", 5).as_deref(), Some(&pk)),
            None,
            "moved onto the other profile of its stamp",
        );
        // Signed but not version 1: the owner's own word, shown as a clear and kept
        // verbatim for relaying while it is small.
        assert_eq!(
            gated(&id, 5, PS, Some("1:FF8800"), signed("1:FF8800", 5).as_deref(), Some(&pk)),
            kept("", Some("1:FF8800")),
            "signed but malformed",
        );
        let edge = format!("2:{}", "a".repeat(RELAY_MAX - 2));
        assert_eq!(gated(&id, 5, PS, Some(&edge), signed(&edge, 5).as_deref(), Some(&pk)), kept("", Some(&edge)), "at the cap");
        let big = format!("2:{}", "a".repeat(RELAY_MAX - 1));
        assert_eq!(gated(&id, 5, PS, Some(&big), signed(&big, 5).as_deref(), Some(&pk)), kept("", None), "past the cap");
        assert_eq!(gated(&id, 5, PS, Some(&big), None, Some(&pk)), None, "unsigned and large");
        assert_eq!(
            gated(&id, 5, PS, Some("3:sparkle"), signed("3:sparkle", 5).as_deref(), Some(&pk)),
            kept("", Some("3:sparkle")),
        );
    }

    /// The date stands only under the master's own signature for this profile and value, never
    /// later than the profile; a bad one refuses the whole field instead of passing as undated.
    #[test]
    fn color_date_gate_takes_only_the_owners_date_for_this_value() {
        let (kp, id, pk) = keys(0x44);
        let say = |at: i64, value: &str| own_field(&kp, &id, 1_000, Some(PS), Some((value, Some(at))));
        let gate = |field: &Sent, chosen: Option<&ChosenAt>| {
            super::gated(&id, 1_000, PS, &pk, Received { value: field.0.as_deref(), sig: field.1.as_deref(), chosen })
                .map(|g| g.chosen.map(|c| c.at))
        };
        let red = say(700, "1:ff2200");
        let date = red.2.as_deref().unwrap();
        assert_eq!(gate(&red, Some(date)), Some(Some(700)), "the owner's own");
        assert_eq!(gate(&red, None), Some(None), "CONTROL: an app that gives no date");
        assert_eq!(red.1, sign(&kp, &id, 1_000, Some(PS), Some("1:ff2200")), "the released pair is unchanged");

        let signed = |domain: &str, kp: &NativeKeypair, stamp: i64, ps: &str, at: i64, value: &str| ChosenAt {
            at, sig: super::super::signed_field::sign(domain, kp, &id, stamp, ps, &dated_words(at, value)),
        };
        let other = keys(0x45).0;
        for (what, bad) in [
            ("another day", ChosenAt { at: 701, sig: date.sig.clone() }),
            ("unsigned", ChosenAt { at: 700, sig: String::new() }),
            ("the other colour's date", *say(900, "1:3366ff").2.unwrap()),
            ("a clear's date", *say(700, "").2.unwrap()),
            ("another profile of the stamp", signed(AT_DOMAIN, &kp, 1_000, PS2, 700, "1:ff2200")),
            ("another stamp", signed(AT_DOMAIN, &kp, 1_001, PS, 700, "1:ff2200")),
            ("another key", signed(AT_DOMAIN, &other, 1_000, PS, 700, "1:ff2200")),
            ("another field", signed("hollow-profile-bg1", &kp, 1_000, PS, 700, "1:ff2200")),
            ("later than the profile", signed(AT_DOMAIN, &kp, 1_000, PS, 1_001, "1:ff2200")),
        ] {
            assert_eq!(gate(&red, Some(&bad)), None, "{what}");
        }
        assert_eq!(gate(&say(1_000, ""), say(1_000, "").2.as_deref()), Some(Some(1_000)), "chosen by this very edit");
        assert_eq!(own_field(&kp, &id, 1_000, None, Some(("", Some(1)))), (None, None, None), "an unsigned profile carries none");
        assert_eq!(own_field(&kp, &id, 1_000, Some(PS), None), (None, None, None), "never heard of: silence");
        assert_eq!(own_field(&kp, &id, 1_000, Some(PS), Some(("1:ff2200", None))).2, None, "no date made up");
    }

    #[test]
    fn color_date_signature_payload_is_pinned() {
        // Pinned: a change here strands every stored and in-flight signature.
        let payload = super::super::signed_field::payload(
            AT_DOMAIN, "12D3KooWTest", 1_700_000_000_000, "cHJvZmlsZQ==", &dated_words(1_690_000_000_000, "1:ff8800,00aaff"),
        );
        assert_eq!(String::from_utf8(payload).unwrap(), "hollow-name-color-at1:61e2b5493a06d26b158bada6cbbed351eca61ccd2859d19e79836c5b46ba3b7d");
    }

    /// Only the holder of the later dated choice answers, and only a sibling that differs.
    #[test]
    fn color_date_a_sibling_is_answered_only_with_a_later_choice() {
        let row = |color: &str, at: Option<i64>| crate::storage::messages::StoredProfile {
            name_color: color.into(), name_color_at: at, updated_at: 100, ..Default::default()
        };
        let date = |at: i64| ChosenAt { at, sig: String::new() };
        fn theirs<'a>(value: Option<&'a str>, chosen: Option<&'a ChosenAt>) -> Received<'a> {
            Received { value, sig: None, chosen }
        }
        let red = row("1:ff2200", Some(50));
        assert!(missed_ours(&red, theirs(Some("1:3366ff"), Some(&date(49)))), "an older choice");
        assert!(missed_ours(&red, theirs(Some("1:3366ff"), None)), "an old app with another colour");
        assert!(missed_ours(&red, theirs(None, None)), "one that says nothing");
        assert!(!missed_ours(&red, theirs(Some("1:ff2200"), None)), "an old app that holds ours");
        assert!(!missed_ours(&red, theirs(Some("1:3366ff"), Some(&date(50)))), "as late as ours");
        assert!(!missed_ours(&red, theirs(Some("1:3366ff"), Some(&date(51)))), "later than ours");
        assert!(!missed_ours(&row("1:ff2200", Some(900)), theirs(Some("1:3366ff"), Some(&date(100)))), "compared by the date we sign");
        assert!(!missed_ours(&row("1:ff2200", None), theirs(Some("1:3366ff"), None)), "ours has no date either");
        assert!(!missed_ours(&row("", None), theirs(None, None)), "we never heard of one");
    }
}
