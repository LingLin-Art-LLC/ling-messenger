//! Session establishment: a minimal SIGMA-style authenticated handshake over
//! a **hybrid** X25519 + ML-KEM-768 key exchange (the same X-Wing-style
//! construction `ling-crypto`'s `hybrid.rs` already uses for the language
//! runtime, reimplemented here directly against `x25519-dalek`/`ml-kem`
//! since this crate is no_std and can't depend on that std-only crate --
//! same reasoning as `identity.rs`'s hybrid signature). Long-term identity
//! keys (`identity.rs`) never touch the key exchange -- only fresh
//! ephemeral hybrid keys do, each signed by the owner's long-term hybrid
//! key over a transcript binding both ephemeral contributions and both
//! random nonces. That gives:
//!
//! - **Forward secrecy**: compromising a long-term signing key lets an
//!   attacker impersonate that identity in FUTURE handshakes, but derives
//!   no information about any past session's traffic key (that requires the
//!   ephemeral secret material, which is never derivable from the signing
//!   key and is dropped once the handshake completes).
//! - **Mutual authentication**: each side proves possession of the identity
//!   key the other already trusts (from its `Roster`) by signing a
//!   transcript that includes the other side's contribution, which defeats
//!   a network attacker who doesn't hold either identity's private key --
//!   including on a hostile LAN.
//! - **Harvest-now-decrypt-later resistance**: the session's traffic key is
//!   derived from *both* the X25519 DH output and the ML-KEM-768
//!   encapsulated secret, combined so recovering it requires breaking
//!   *both* -- an attacker recording today's ciphertext gains nothing even
//!   with a future quantum computer that breaks X25519 alone.
//!
//! ## Message shapes (why initiator and responder need different amounts of
//! ephemeral randomness)
//! ML-KEM is a KEM, not a DH: only one side generates a KEM keypair, the
//! other *encapsulates against it*. The initiator publishes a hybrid public
//! key (X25519 ephemeral pubkey ‖ ML-KEM-768 encapsulation key) as
//! [`HandshakeInit`] -- generating a full ML-KEM-768 keypair needs a 64-byte
//! seed, so `initiate` needs 32+64=96 bytes of fresh randomness. The
//! responder never generates an ML-KEM keypair of its own: it generates only
//! its own X25519 ephemeral secret (32 bytes) and *encapsulates* against the
//! initiator's ML-KEM key, which needs 32 bytes to seed the encapsulation's
//! internal randomness (see [`SeedRng`]) -- so `respond` needs 64 bytes
//! total, not 96.
//!
//! What this does NOT provide (staged -- see the crate README): protection
//! against trusting an impostor the *first* time you add them (`LingId`
//! comparison out of band is what's supposed to catch that, not this
//! handshake); continuous post-compromise ratcheting within one session
//! (forward secrecy resets at the next handshake, not on every message like
//! Signal's Double Ratchet); replay/reorder tolerance at the transport layer
//! (see `wire.rs`).
//!
//! The wire messages are variable-length (dominated by the ~1.2KB hybrid
//! public key / ~1.1KB hybrid ciphertext, not the identity signature sizes)
//! -- too big for one UDP datagram, which is why the kernel embedder carries
//! the handshake over TCP (see the crate README). Callers own framing them
//! onto the wire; this crate does no I/O.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::convert::Infallible;
use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey, DecapsulationKey, KeyExport, MlKem768};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::identity::{self, Identity, PublicIdentity};

pub const NONCE_LEN: usize = 16;
const X25519_LEN: usize = 32;

const COMBINER_LABEL: &[u8] = b"lingmsg-hybrid-x25519-mlkem768-v1";

/// Mix the X25519 and ML-KEM-768 shared secrets (plus the transcript's
/// ephemeral/recipient public values) into one session-establishment
/// secret. Hashing rather than XORing, and binding the public values, is
/// what gives IND-CCA2 security under the standard hybrid-KEM-combiner
/// assumption -- identical construction to `ling-crypto::hybrid::combine`.
fn combine(ss_mlkem: &[u8], ss_x25519: &[u8], eph_pk: &[u8], recipient_pk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(COMBINER_LABEL);
    h.update(ss_mlkem);
    h.update(ss_x25519);
    h.update(eph_pk);
    h.update(recipient_pk);
    h.finalize().into()
}

/// A deterministic `CryptoRng` over an HKDF-SHA256 stream, seeded from
/// caller-supplied entropy. `ml-kem`'s encapsulation needs an RNG under the
/// hood (its ciphertext embeds encapsulation randomness by construction,
/// not just the shared secret) -- this lets the responder's ephemeral
/// randomness stay "caller sources real entropy once, everything downstream
/// is a deterministic function of it," the same pattern `Identity::from_seed`
/// and the classical `EphemeralKeypair::from_seed` already use, instead of
/// reaching for an OS RNG a bare-metal kernel doesn't have.
struct SeedRng {
    hk: Hkdf<Sha256>,
    counter: u64,
}

impl SeedRng {
    fn new(seed: &[u8]) -> SeedRng {
        SeedRng { hk: Hkdf::<Sha256>::new(None, seed), counter: 0 }
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.counter += 1;
        let info = self.counter.to_be_bytes();
        self.hk
            .expand(&info, dst)
            .expect("SeedRng only ever fills small, bounded ml-kem-internal buffers, well within HKDF-SHA256's 8160-byte limit");
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

/// Confirms `SeedRng` satisfies the bound `encapsulate_with_rng` needs.
const _: fn() = || {
    fn assert_crypto_rng<R: CryptoRng>() {}
    assert_crypto_rng::<SeedRng>();
};

/// A single-use hybrid keypair: X25519 (via `x25519-dalek`'s
/// `static_secrets` feature, the same from-bytes pattern
/// `ling-kernel`'s own TLS client already uses) plus, for the initiator
/// only, a full ML-KEM-768 keypair. Used exactly once per handshake and
/// then dropped.
pub struct EphemeralKeypair {
    x25519_secret: StaticSecret,
    mlkem_dk: Option<DecapsulationKey<MlKem768>>,
}

impl EphemeralKeypair {
    fn x25519_from_bytes(seed: [u8; X25519_LEN]) -> (StaticSecret, X25519Public) {
        let secret = StaticSecret::from(seed);
        let public = X25519Public::from(&secret);
        (secret, public)
    }
}

pub struct HandshakeInit {
    /// `x25519_eph_pub (32B) ‖ mlkem768_encapsulation_key (1184B)`.
    pub hybrid_pub: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
}

pub struct HandshakeResp {
    /// `x25519_eph_pub (32B) ‖ mlkem768_ciphertext (1088B)`.
    pub hybrid_ct: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub sig: Vec<u8>,
}

pub struct HandshakeFinish {
    pub sig: Vec<u8>,
}

/// An established session: one symmetric ratchet (KDF chain) per direction,
/// seeded from the handshake's directional keys. Every frame uses a fresh
/// message key taken off the chain, and the chain key is replaced by its
/// one-way successor (see `wire.rs`). Opaque outside the crate on purpose --
/// the only way to use one is through `wire::seal`/`wire::open`.
pub struct Session {
    /// The send chain key and the counter of the next frame we send.
    pub(crate) send_chain: [u8; 32],
    pub(crate) send_counter: u64,
    /// The receive chain key, positioned at `recv_next` (the lowest counter
    /// not yet derived from it).
    pub(crate) recv_chain: [u8; 32],
    pub(crate) recv_next: u64,
    /// Message keys for frames skipped over (they arrived later than a
    /// higher-numbered frame), kept so a late frame can still be read once.
    /// Bounded by `wire::MAX_KEPT`; a key is deleted the moment it's used.
    pub(crate) skipped: BTreeMap<u64, [u8; 32]>,
}

impl Session {
    pub(crate) fn new(send: [u8; 32], recv: [u8; 32]) -> Session {
        Session { send_chain: send, send_counter: 0, recv_chain: recv, recv_next: 0, skipped: BTreeMap::new() }
    }
}

fn transcript(a_pub: &[u8], a_nonce: &[u8; NONCE_LEN], b_pub: &[u8], b_nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut t = Vec::with_capacity(10 + a_pub.len() + NONCE_LEN + b_pub.len() + NONCE_LEN);
    t.extend_from_slice(b"lingmsg-v2");
    t.extend_from_slice(a_pub);
    t.extend_from_slice(a_nonce);
    t.extend_from_slice(b_pub);
    t.extend_from_slice(b_nonce);
    t
}

/// initiator-key || responder-key, directionally split so the two sides of
/// a conversation never share a nonce counter under the same key.
fn derive_directional_keys(shared: &[u8; 32], i_nonce: &[u8; NONCE_LEN], r_nonce: &[u8; NONCE_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut salt = [0u8; NONCE_LEN * 2];
    salt[..NONCE_LEN].copy_from_slice(i_nonce);
    salt[NONCE_LEN..].copy_from_slice(r_nonce);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = [0u8; 64];
    hk.expand(b"lingmsg v2 session keys", &mut okm).expect("64-byte okm is well within HKDF-SHA256's 8160-byte limit");
    let mut key_i_to_r = [0u8; 32];
    let mut key_r_to_i = [0u8; 32];
    key_i_to_r.copy_from_slice(&okm[..32]);
    key_r_to_i.copy_from_slice(&okm[32..]);
    (key_i_to_r, key_r_to_i)
}

/// Step 1 (initiator). `eph_seed` must be 96 bytes of fresh randomness (see
/// the module doc for why initiator and responder need different amounts):
/// the first 32 seed the X25519 ephemeral secret, the remaining 64 seed the
/// ML-KEM-768 keypair. `nonce` must also be fresh.
pub fn initiate(eph_seed: [u8; 96], nonce: [u8; NONCE_LEN]) -> (EphemeralKeypair, HandshakeInit) {
    let mut x25519_seed = [0u8; X25519_LEN];
    x25519_seed.copy_from_slice(&eph_seed[..X25519_LEN]);
    let (x25519_secret, x25519_public) = EphemeralKeypair::x25519_from_bytes(x25519_seed);

    let mut mlkem_seed = [0u8; 64];
    mlkem_seed.copy_from_slice(&eph_seed[X25519_LEN..]);
    let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(Array::from(mlkem_seed));
    let mlkem_ek = mlkem_dk.encapsulation_key();

    let mut hybrid_pub = Vec::with_capacity(X25519_LEN + mlkem_ek.to_bytes().as_slice().len());
    hybrid_pub.extend_from_slice(x25519_public.as_bytes());
    hybrid_pub.extend_from_slice(mlkem_ek.to_bytes().as_slice());

    let kp = EphemeralKeypair { x25519_secret, mlkem_dk: Some(mlkem_dk) };
    let msg = HandshakeInit { hybrid_pub, nonce };
    (kp, msg)
}

/// Step 2 (responder): consume the initiator's hybrid public key, encapsulate
/// against it, sign our contribution with our long-term hybrid identity, and
/// derive the session (its keys are only actually trustworthy once the
/// initiator's step-3 sig verifies too -- `finish_responder`). `eph_seed`
/// must be 64 bytes of fresh randomness: the first 32 seed our X25519
/// ephemeral secret, the remaining 32 seed the ML-KEM-768 encapsulation's
/// internal randomness (see [`SeedRng`]).
pub fn respond(identity: &Identity, init: &HandshakeInit, eph_seed: [u8; 64], nonce: [u8; NONCE_LEN]) -> Option<(HandshakeResp, Session)> {
    if init.hybrid_pub.len() <= X25519_LEN {
        return None;
    }
    let (init_x25519_pub, init_mlkem_ek_bytes) = init.hybrid_pub.split_at(X25519_LEN);

    let mut x25519_seed = [0u8; X25519_LEN];
    x25519_seed.copy_from_slice(&eph_seed[..X25519_LEN]);
    let (x25519_secret, x25519_public) = EphemeralKeypair::x25519_from_bytes(x25519_seed);

    let mut init_x25519_arr = [0u8; X25519_LEN];
    init_x25519_arr.copy_from_slice(init_x25519_pub);
    let ss_x25519 = x25519_secret.diffie_hellman(&X25519Public::from(init_x25519_arr));

    let ek_arr = Array::try_from(init_mlkem_ek_bytes).ok()?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).ok()?;
    let mut rng = SeedRng::new(&eph_seed[X25519_LEN..]);
    let (ct, ss_mlkem) = ek.encapsulate_with_rng(&mut rng);

    let mut hybrid_ct = Vec::with_capacity(X25519_LEN + ct.as_slice().len());
    hybrid_ct.extend_from_slice(x25519_public.as_bytes());
    hybrid_ct.extend_from_slice(ct.as_slice());

    let shared = combine(ss_mlkem.as_slice(), ss_x25519.as_bytes(), &hybrid_ct, &init.hybrid_pub);

    let t = transcript(&init.hybrid_pub, &init.nonce, &hybrid_ct, &nonce);
    let sig = identity.sign(&t);
    let resp = HandshakeResp { hybrid_ct, nonce, sig };
    let (key_i_to_r, key_r_to_i) = derive_directional_keys(&shared, &init.nonce, &nonce);
    let session = Session::new(key_r_to_i, key_i_to_r);
    Some((resp, session))
}

/// Step 3 (initiator): verify the responder's signature against
/// `peer_identity` -- the hybrid public identity already on file in the
/// `Roster` for the friend we *think* we're talking to, never a key taken
/// from this message. Returns `None` if that verification fails (wrong
/// signer, tampered transcript, or a malformed response) -- the caller must
/// not derive or trust a session in that case.
pub fn finish_initiator(identity: &Identity, our_kp: &EphemeralKeypair, our_init: &HandshakeInit, peer_identity: &PublicIdentity, resp: &HandshakeResp) -> Option<(HandshakeFinish, Session)> {
    let t = transcript(&our_init.hybrid_pub, &our_init.nonce, &resp.hybrid_ct, &resp.nonce);
    if !identity::verify(peer_identity, &t, &resp.sig) {
        return None;
    }
    if resp.hybrid_ct.len() <= X25519_LEN {
        return None;
    }
    let (resp_x25519_pub, ct_pq) = resp.hybrid_ct.split_at(X25519_LEN);
    let mut resp_x25519_arr = [0u8; X25519_LEN];
    resp_x25519_arr.copy_from_slice(resp_x25519_pub);
    let ss_x25519 = our_kp.x25519_secret.diffie_hellman(&X25519Public::from(resp_x25519_arr));

    let mlkem_dk = our_kp.mlkem_dk.as_ref()?;
    let ss_mlkem = mlkem_dk.decapsulate_slice(ct_pq).ok()?;

    let shared = combine(ss_mlkem.as_slice(), ss_x25519.as_bytes(), &resp.hybrid_ct, &our_init.hybrid_pub);
    let (key_i_to_r, key_r_to_i) = derive_directional_keys(&shared, &our_init.nonce, &resp.nonce);
    let session = Session::new(key_i_to_r, key_r_to_i);
    let our_sig = identity.sign(&t);
    Some((HandshakeFinish { sig: our_sig }, session))
}

/// Step 4 (responder): verify the initiator's step-3 signature against
/// `peer_identity` (again, from the `Roster`, not from the wire). Only once
/// this returns `true` has mutual authentication actually completed -- a
/// responder that starts using its `Session` before this check is trusting
/// an unauthenticated peer.
pub fn finish_responder(peer_identity: &PublicIdentity, init: &HandshakeInit, resp: &HandshakeResp, finish: &HandshakeFinish) -> bool {
    let t = transcript(&init.hybrid_pub, &init.nonce, &resp.hybrid_ct, &resp.nonce);
    identity::verify(peer_identity, &t, &finish.sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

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

    #[test]
    fn hybrid_handshake_agrees_on_a_session_both_directions() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);

        let (a_kp, init) = initiate(eph_seed_a(1), [7u8; NONCE_LEN]);
        let (resp, mut bob_session) = respond(&bob, &init, eph_seed_b(1), [8u8; NONCE_LEN]).expect("bob responds");
        let (_finish, mut alice_session) = finish_initiator(&alice, &a_kp, &init, &bob.public(), &resp).expect("bob's signature verifies against his known key");

        let frame = crate::wire::seal(&mut alice_session, crate::wire::KIND_TEXT, b"hello bob");
        let (kind, body) = crate::wire::open(&mut bob_session, &frame).expect("bob decrypts alice's message");
        assert_eq!(kind, crate::wire::KIND_TEXT);
        assert_eq!(body, b"hello bob");
    }

    #[test]
    fn impersonator_without_the_real_identity_key_fails_the_handshake() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);
        let mallory = Identity::from_seed([3u8; 32]);

        let (a_kp, init) = initiate(eph_seed_a(2), [7u8; NONCE_LEN]);
        let (resp, _mallory_session) = respond(&mallory, &init, eph_seed_b(2), [8u8; NONCE_LEN]).unwrap();

        let result = finish_initiator(&alice, &a_kp, &init, &bob.public(), &resp);
        assert!(result.is_none(), "a handshake signed by the wrong identity must not be accepted");
    }

    #[test]
    fn replayed_handshake_transcript_does_not_verify_against_a_different_finish() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);

        let (a_kp1, init1) = initiate(eph_seed_a(3), [7u8; NONCE_LEN]);
        let (resp1, _s1) = respond(&bob, &init1, eph_seed_b(3), [8u8; NONCE_LEN]).unwrap();
        let (finish1, _alice_s1) = finish_initiator(&alice, &a_kp1, &init1, &bob.public(), &resp1).unwrap();

        let (_a_kp2, init2) = initiate(eph_seed_a(4), [9u8; NONCE_LEN]);
        let (resp2, _s2) = respond(&bob, &init2, eph_seed_b(4), [12u8; NONCE_LEN]).unwrap();

        assert!(!finish_responder(&alice.public(), &init2, &resp2, &finish1));
    }

    #[test]
    fn tampered_hybrid_ciphertext_breaks_the_initiators_verification() {
        let alice = Identity::from_seed([1u8; 32]);
        let bob = Identity::from_seed([2u8; 32]);

        let (a_kp, init) = initiate(eph_seed_a(5), [7u8; NONCE_LEN]);
        let (mut resp, _bob_session) = respond(&bob, &init, eph_seed_b(5), [8u8; NONCE_LEN]).unwrap();
        let last = resp.hybrid_ct.len() - 1;
        resp.hybrid_ct[last] ^= 0x01;

        assert!(finish_initiator(&alice, &a_kp, &init, &bob.public(), &resp).is_none(), "tampering the ciphertext must invalidate the signed transcript");
    }
}
