//! Encrypted message framing on top of an established `handshake::Session`,
//! with a per-message symmetric ratchet and a bounded tolerance for late /
//! reordered frames.
//!
//! **The ratchet.** Each direction has a chain key, seeded from the
//! handshake's directional key. Frame `n` is sealed with a message key
//! derived from chain key `n`, and chain key `n + 1` is a one-way function of
//! chain key `n` (both via HKDF-SHA256 with distinct labels):
//!
//! ```text
//!   mk_n   = HKDF(ck_n, "lingmsg ratchet v1 message")
//!   ck_n+1 = HKDF(ck_n, "lingmsg ratchet v1 chain")
//! ```
//!
//! Old chain keys are overwritten as the chain moves on, and every message
//! key is used exactly once and then dropped. So someone who steals a
//! session's *current* state can read later frames of that session but not
//! earlier ones: forward secrecy within a session, not only between
//! sessions. (This is the symmetric half of a Double Ratchet; there is no
//! DH ratchet inside a session -- a fresh hybrid handshake gives a new root.)
//!
//! **The frame.** `version (1B) ‖ counter (8B, big-endian) ‖ ChaCha20-Poly1305
//! ciphertext`. The 9-byte header is authenticated as associated data, so it
//! can't be altered; the nonce is the counter (unique per message key anyway).
//!
//! **Late and reordered frames.** A frame ahead of the next expected counter
//! is accepted if it's at most `MAX_SKIP` ahead: the receiver walks the chain
//! forward, keeping the message keys of the frames it skipped (at most
//! `MAX_KEPT` of them, oldest dropped first), so those frames can still be
//! read when they turn up. A frame older than that, or one already read, is
//! rejected: its key no longer exists. Nothing is committed until a frame
//! authenticates, so a forged or garbled frame can't make the receiver skip
//! ahead or discard keys.

use alloc::vec::Vec;
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, Key, KeyInit, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::handshake::Session;

pub const KIND_TEXT: u8 = 0;
/// A "ping" -- an attention nudge with no text body. The receiver plays a
/// sound; rate-limited by the sender (see the kernel's Messenger driver).
pub const KIND_PING: u8 = 1;
/// A nick change: the body is the sender's new UTF-8 handle. The receiver
/// re-labels this peer in its roster (and thus the sidebar + chat), keyed by
/// the stable session identity -- so messages keep flowing across a rename.
pub const KIND_NICK: u8 = 2;
/// A typing indicator (empty body): the receiver shows "typing..." for a few
/// seconds unless it's refreshed.
pub const KIND_TYPING: u8 = 3;

/// The frame format this module writes (the first byte of every frame).
pub const FRAME_VERSION: u8 = 3;
pub const HEADER_LEN: usize = 9;
/// How far ahead of the next expected frame an arriving one may be.
pub const MAX_SKIP: u64 = 256;
/// How many skipped message keys are kept for late frames.
pub const MAX_KEPT: usize = 512;

fn nonce_from_counter(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::clone_from_slice(&n)
}

/// One step of a chain: `(message key, next chain key)`.
fn step(chain: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::from_prk(chain).expect("a 32-byte chain key is a valid HKDF-SHA256 PRK");
    let mut mk = [0u8; 32];
    let mut next = [0u8; 32];
    hk.expand(b"lingmsg ratchet v1 message", &mut mk).expect("32-byte okm is well within HKDF-SHA256's limit");
    hk.expand(b"lingmsg ratchet v1 chain", &mut next).expect("32-byte okm is well within HKDF-SHA256's limit");
    (mk, next)
}

fn header(counter: u64) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0] = FRAME_VERSION;
    h[1..].copy_from_slice(&counter.to_be_bytes());
    h
}

/// Seal `body` (tagged with a message `kind`) as the next frame of the
/// session, advancing the send chain. The returned bytes are a complete
/// frame -- put them on the wire as-is.
pub fn seal(session: &mut Session, kind: u8, body: &[u8]) -> Vec<u8> {
    let counter = session.send_counter;
    let (mk, next) = step(&session.send_chain);
    session.send_chain = next;
    session.send_counter += 1;
    let mut plaintext = Vec::with_capacity(1 + body.len());
    plaintext.push(kind);
    plaintext.extend_from_slice(body);
    let h = header(counter);
    let ct = ChaCha20Poly1305::new(Key::from_slice(&mk))
        .encrypt(&nonce_from_counter(counter), Payload { msg: plaintext.as_slice(), aad: &h })
        .expect("chacha20poly1305 seal cannot fail on well-formed input");
    let mut frame = Vec::with_capacity(HEADER_LEN + ct.len());
    frame.extend_from_slice(&h);
    frame.extend_from_slice(&ct);
    frame
}

fn decrypt(mk: &[u8; 32], counter: u64, h: &[u8], ct: &[u8]) -> Option<(u8, Vec<u8>)> {
    let pt = ChaCha20Poly1305::new(Key::from_slice(mk)).decrypt(&nonce_from_counter(counter), Payload { msg: ct, aad: h }).ok()?;
    if pt.is_empty() {
        return None;
    }
    Some((pt[0], pt[1..].to_vec()))
}

/// The counter a frame claims (from its header), if it's a frame of this format.
pub fn frame_counter(frame: &[u8]) -> Option<u64> {
    if frame.len() <= HEADER_LEN || frame[0] != FRAME_VERSION {
        return None;
    }
    let mut c = [0u8; 8];
    c.copy_from_slice(&frame[1..HEADER_LEN]);
    Some(u64::from_be_bytes(c))
}

/// Open a received frame. On success returns `(kind, body)` and moves the
/// receive state on; on any failure -- tampered or truncated frame, wrong
/// session, a replay, or a frame too old or too far ahead -- returns `None`
/// and leaves the state exactly as it was.
pub fn open(session: &mut Session, frame: &[u8]) -> Option<(u8, Vec<u8>)> {
    let counter = frame_counter(frame)?;
    let (h, ct) = frame.split_at(HEADER_LEN);
    if counter < session.recv_next {
        // a late frame: readable only if its key was kept, and only once
        let mk = *session.skipped.get(&counter)?;
        let out = decrypt(&mk, counter, h, ct)?;
        session.skipped.remove(&counter);
        return Some(out);
    }
    if counter - session.recv_next > MAX_SKIP {
        return None;
    }
    // walk the chain forward on a copy; commit only if the frame authenticates
    let mut chain = session.recv_chain;
    let mut passed: Vec<(u64, [u8; 32])> = Vec::new();
    let mut n = session.recv_next;
    while n < counter {
        let (mk, next) = step(&chain);
        passed.push((n, mk));
        chain = next;
        n += 1;
    }
    let (mk, next) = step(&chain);
    let out = decrypt(&mk, counter, h, ct)?;
    session.recv_chain = next;
    session.recv_next = counter + 1;
    for (c, k) in passed {
        session.skipped.insert(c, k);
    }
    while session.skipped.len() > MAX_KEPT {
        let oldest = *session.skipped.keys().next().expect("non-empty");
        session.skipped.remove(&oldest);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{handshake, identity::Identity};

    /// `salt` varies every byte fed into the handshake so two calls with
    /// different salts never produce the same session keys (all-same-bytes
    /// seeds would otherwise collide across calls).
    fn eph_seed_a(salt: u8) -> [u8; 96] {
        let mut s = [0u8; 96];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(10 ^ salt);
        }
        s
    }
    fn eph_seed_b(salt: u8) -> [u8; 64] {
        let mut s = [0u8; 64];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(20 ^ salt);
        }
        s
    }

    fn paired_sessions(salt: u8) -> (Session, Session) {
        let bob = Identity::from_seed([2u8 ^ salt; 32]);
        let (a_kp, init) = handshake::initiate(eph_seed_a(salt), [7u8 ^ salt; handshake::NONCE_LEN]);
        let (resp, bob_session) = handshake::respond(&bob, &init, eph_seed_b(salt), [8u8 ^ salt; handshake::NONCE_LEN]).expect("bob responds");
        let alice = Identity::from_seed([1u8 ^ salt; 32]);
        let (_finish, alice_session) = handshake::finish_initiator(&alice, &a_kp, &init, &bob.public(), &resp).unwrap();
        (alice_session, bob_session)
    }

    #[test]
    fn sequential_messages_both_directions() {
        let (mut a, mut b) = paired_sessions(1);
        for i in 0..5 {
            let msg = alloc::format!("msg {i}");
            let frame = seal(&mut a, KIND_TEXT, msg.as_bytes());
            let (kind, body) = open(&mut b, &frame).unwrap();
            assert_eq!(kind, KIND_TEXT);
            assert_eq!(body, msg.as_bytes());
        }
        let frame = seal(&mut b, KIND_TEXT, b"reply");
        assert_eq!(open(&mut a, &frame).unwrap().1, b"reply");
    }

    #[test]
    fn reordered_frames_all_open_exactly_once() {
        let (mut a, mut b) = paired_sessions(2);
        let frames: Vec<Vec<u8>> = (0..6).map(|i| seal(&mut a, KIND_TEXT, alloc::format!("m{i}").as_bytes())).collect();
        for &i in &[3usize, 0, 5, 1, 4, 2] {
            assert_eq!(open(&mut b, &frames[i]).unwrap().1, alloc::format!("m{i}").as_bytes(), "frame {i}");
        }
        for f in &frames {
            assert!(open(&mut b, f).is_none(), "a replay must not open");
        }
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn replay_of_the_newest_frame_is_rejected() {
        let (mut a, mut b) = paired_sessions(3);
        let f = seal(&mut a, KIND_TEXT, b"once");
        assert!(open(&mut b, &f).is_some());
        assert!(open(&mut b, &f).is_none());
    }

    #[test]
    fn a_frame_too_far_ahead_is_rejected_and_changes_nothing() {
        let (mut a, mut b) = paired_sessions(4);
        let mut last = Vec::new();
        for _ in 0..(MAX_SKIP + 2) {
            last = seal(&mut a, KIND_TEXT, b"x");
        }
        assert!(open(&mut b, &last).is_none());
        assert_eq!(b.recv_next, 0);
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn a_forged_frame_cannot_make_the_receiver_skip_ahead() {
        let (mut a, mut b) = paired_sessions(5);
        let good = seal(&mut a, KIND_TEXT, b"real");
        let mut forged = header(50).to_vec();
        forged.extend_from_slice(&[0u8; 40]);
        assert!(open(&mut b, &forged).is_none());
        assert_eq!(b.recv_next, 0);
        assert!(b.skipped.is_empty());
        assert_eq!(open(&mut b, &good).unwrap().1, b"real");
    }

    #[test]
    fn the_header_is_authenticated() {
        let (mut a, mut b) = paired_sessions(6);
        let _f0 = seal(&mut a, KIND_TEXT, b"zero");
        let mut f1 = seal(&mut a, KIND_TEXT, b"one");
        // relabel frame 1 as frame 0: the counter is AAD, so it must fail
        f1[1..HEADER_LEN].copy_from_slice(&0u64.to_be_bytes());
        assert!(open(&mut b, &f1).is_none());
    }

    #[test]
    fn tampered_ciphertext_fails_to_open() {
        let (mut a, mut b) = paired_sessions(7);
        let mut frame = seal(&mut a, KIND_TEXT, b"hello");
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        assert!(open(&mut b, &frame).is_none());
    }

    #[test]
    fn wrong_session_key_cannot_open_the_frame() {
        let (mut a, _b) = paired_sessions(8);
        let (_a2, mut unrelated) = paired_sessions(9);
        let frame = seal(&mut a, KIND_TEXT, b"hello");
        assert!(open(&mut unrelated, &frame).is_none());
    }

    #[test]
    fn every_frame_uses_a_different_key() {
        let (mut a, _b) = paired_sessions(10);
        let c0 = a.send_chain;
        let f1 = seal(&mut a, KIND_TEXT, b"same");
        let f2 = seal(&mut a, KIND_TEXT, b"same");
        assert_ne!(f1[HEADER_LEN..], f2[HEADER_LEN..]);
        assert_ne!(c0, a.send_chain);
    }

    #[test]
    fn a_stolen_current_state_cannot_read_earlier_frames() {
        let (mut a, mut b) = paired_sessions(11);
        let early = seal(&mut a, KIND_TEXT, b"secret from before");
        assert!(open(&mut b, &early).is_some());
        // an attacker copies b's state now: early's key is gone from it
        let mut stolen = Session { send_chain: b.send_chain, send_counter: b.send_counter, recv_chain: b.recv_chain, recv_next: b.recv_next, skipped: b.skipped.clone() };
        assert!(open(&mut stolen, &early).is_none());
    }

    #[test]
    fn kept_keys_are_bounded() {
        let (mut a, mut b) = paired_sessions(12);
        let mut frames = Vec::new();
        for _ in 0..(MAX_KEPT as u64 + 200) {
            frames.push(seal(&mut a, KIND_TEXT, b"x"));
        }
        // read every 200th frame: each read skips 199 and keeps their keys
        let mut i = 199;
        while i < frames.len() {
            assert!(open(&mut b, &frames[i]).is_some());
            i += 200;
        }
        assert!(b.skipped.len() <= MAX_KEPT);
        // the oldest skipped frames were dropped, the newest kept
        assert!(open(&mut b, &frames[0]).is_none());
        assert!(open(&mut b, &frames[frames.len() - 2]).is_some());
    }
}
