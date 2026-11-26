//! ling-messenger: the P2P end-to-end-encrypted chat core for LingOS.
//! `no_std` + `alloc`, real crypto (see the crate README for exactly what
//! security properties the handshake does and doesn't provide).
//!
//! This crate is pure protocol logic: identity (`identity.rs`), a
//! mutually-authenticated session handshake (`handshake.rs`), encrypted,
//! per-message-ratcheted framing (`wire.rs`), a friend roster (`friend.rs`),
//! `lingmsg://` friend links (`link.rs`) and a passphrase-wrapped identity
//! seed (`vault.rs`). It does
//! no I/O -- no sockets, no LAN discovery, no UI. The kernel embedder
//! (`ling-kernel/src/drivers/messenger.rs`) owns all of that: it decides
//! when to send a UDP datagram, when a handshake message arrived, and how
//! to draw the friends sidebar. Same division of labor as `bring-browser`
//! and `horizon-browser`: the portable, host-testable logic lives here.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod friend;
pub mod handshake;
pub mod identity;
pub mod link;
pub mod vault;
pub mod wire;

pub use friend::{Friend, Roster};
pub use handshake::{EphemeralKeypair, HandshakeFinish, HandshakeInit, HandshakeResp, Session};
pub use identity::{Identity, LingId, PublicIdentity};
pub use link::FriendLink;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn eph_seed_a(salt: u8) -> [u8; 96] {
        let mut s = [0u8; 96];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(30 ^ salt);
        }
        s
    }
    fn eph_seed_b(salt: u8) -> [u8; 64] {
        let mut s = [0u8; 64];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(40 ^ salt);
        }
        s
    }

    #[test]
    fn full_handshake_and_message_round_trip() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);

        // Each side has already added the other as a friend (LingId
        // compared out of band), so each already trusts the other's key.
        let mut alice_roster = Roster::new();
        alice_roster.add("bob".to_string(), bob.public());
        let mut bob_roster = Roster::new();
        bob_roster.add("alice".to_string(), alice.public());

        let (a_kp, init) = handshake::initiate(eph_seed_a(1), [7u8; handshake::NONCE_LEN]);
        let (resp, mut bob_session) = handshake::respond(&bob, &init, eph_seed_b(1), [8u8; handshake::NONCE_LEN]).expect("bob responds");

        let alice_knows_bob_as = alice_roster.find(&bob.public()).expect("bob is alice's friend");
        let (finish, mut alice_session) = handshake::finish_initiator(&alice, &a_kp, &init, &alice_knows_bob_as.public_identity, &resp).expect("bob's signature must verify against his known key");

        let bob_knows_alice_as = bob_roster.find(&alice.public()).expect("alice is bob's friend");
        assert!(handshake::finish_responder(&bob_knows_alice_as.public_identity, &init, &resp, &finish), "alice's signature must verify against her known key");

        let frame = wire::seal(&mut alice_session, wire::KIND_TEXT, b"hello bob");
        let (kind, body) = wire::open(&mut bob_session, &frame).expect("bob should decrypt alice's message");
        assert_eq!(kind, wire::KIND_TEXT);
        assert_eq!(body, b"hello bob");

        let frame2 = wire::seal(&mut bob_session, wire::KIND_TEXT, b"hi alice");
        let (_, body2) = wire::open(&mut alice_session, &frame2).expect("alice should decrypt bob's reply");
        assert_eq!(body2, b"hi alice");
    }

    #[test]
    fn impersonator_without_the_real_identity_key_fails_the_handshake() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);
        // Mallory doesn't hold bob's identity key but tries to answer as him.
        let mallory = Identity::from_seed([3u8; 32]);

        let (a_kp, init) = handshake::initiate(eph_seed_a(2), [7u8; handshake::NONCE_LEN]);
        let (resp, _mallory_session) = handshake::respond(&mallory, &init, eph_seed_b(2), [8u8; handshake::NONCE_LEN]).expect("mallory responds");

        // Alice checks the response against BOB's known key from her roster,
        // not whatever key actually produced the signature -- must fail.
        let result = handshake::finish_initiator(&alice, &a_kp, &init, &bob.public(), &resp);
        assert!(result.is_none(), "a handshake signed by the wrong identity must not be accepted");
    }

    #[test]
    fn replayed_handshake_transcript_does_not_verify_against_a_different_finish() {
        // Two independent handshakes between the same two identities produce
        // different transcripts (fresh nonces each time), so a finish
        // signature from session A must not verify against session B.
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);

        let (a_kp1, init1) = handshake::initiate(eph_seed_a(3), [7u8; handshake::NONCE_LEN]);
        let (resp1, _s1) = handshake::respond(&bob, &init1, eph_seed_b(3), [8u8; handshake::NONCE_LEN]).expect("bob responds");
        let (finish1, _alice_s1) = handshake::finish_initiator(&alice, &a_kp1, &init1, &bob.public(), &resp1).unwrap();

        let (_a_kp2, init2) = handshake::initiate(eph_seed_a(4), [9u8; handshake::NONCE_LEN]);
        let (resp2, _s2) = handshake::respond(&bob, &init2, eph_seed_b(4), [12u8; handshake::NONCE_LEN]).expect("bob responds");

        assert!(!handshake::finish_responder(&alice.public(), &init2, &resp2, &finish1));
    }
}
