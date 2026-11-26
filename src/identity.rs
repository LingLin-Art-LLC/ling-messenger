//! Long-term identity: a **hybrid** Ed25519 + ML-DSA-87 keypair. Hybrid
//! because nobody should bet a whole protocol on a lattice scheme that's
//! only a few years old, and nobody building today should ignore that a
//! large enough quantum computer breaks Ed25519 outright (Shor's algorithm)
//! -- the same reasoning `ling-crypto`'s `hybrid.rs`/`pq_sig.rs` already
//! documents for the language runtime's own `lingtp://`. A hybrid signature
//! here is **AND-composed**: `verify` only succeeds if *both* components
//! verify, so forging one requires forging both -- breaking Ed25519 alone
//! (a future quantum computer) or breaking ML-DSA-87 alone (an unexpected
//! flaw in a five-year-old NIST standard) isn't enough on its own.
//!
//! It's still the *only* long-term key material -- session establishment
//! (`handshake.rs`) uses fresh ephemeral (hybrid) keys every time, so
//! compromising this signing key lets an attacker impersonate you in FUTURE
//! sessions but cannot decrypt any past conversation.
//!
//! `LingId` is a short, shareable fingerprint of the *hybrid* public key --
//! not a secret, safe to read aloud or paste in the clear. It plays the same
//! role a Signal "safety number" or an SSH host-key fingerprint does: the
//! string you compare with a friend out of band before trusting a "friend
//! request" actually came from them and not a network attacker.

use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _,
    VerifyingKey as EdVerifyingKey,
};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    Keypair as _, MlDsa87, Seed as MlDsaSeed, Signature as MlDsaSignature, Signer as _,
    SigningKey as MlDsaSigningKey, Verifier as _, VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha256};

/// Ed25519 signatures are always exactly this long -- stable across the
/// whole ecosystem, unlike ML-DSA-87's signature length (which we never
/// hardcode; see `sign`/`verify` below).
pub const ED25519_SIG_LEN: usize = 64;

pub struct Identity {
    ed25519: EdSigningKey,
    mldsa87: MlDsaSigningKey<MlDsa87>,
}

/// The public half of a hybrid identity -- what you actually hand to a
/// friend (via a `Friend` entry) or put in a `lingmsg://` bundle. The
/// ML-DSA-87 key is carried as its encoded bytes rather than a live/parsed
/// key object: friends' public identities sit in a `Roster` doing nothing
/// but equality checks and occasional `verify` calls, so there's no benefit
/// to keeping them parsed, and it keeps this type trivially `Clone`/`Eq`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicIdentity {
    pub ed25519: EdVerifyingKey,
    pub mldsa87: Vec<u8>,
}

impl PublicIdentity {
    /// `ed25519_pk (32B) ‖ mldsa87_encoded_vk` -- the form friends' identities
    /// take on disk, on the wire and in `lingmsg://` links.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + self.mldsa87.len());
        v.extend_from_slice(self.ed25519.as_bytes());
        v.extend_from_slice(&self.mldsa87);
        v
    }

    /// The inverse of `to_bytes`. Checks the Ed25519 half and a sane overall
    /// size; the ML-DSA half is validated when it's first used to verify.
    pub fn from_bytes(b: &[u8]) -> Option<PublicIdentity> {
        if b.len() <= 32 || b.len() > 32 + 4096 {
            return None;
        }
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&b[..32]);
        let ed25519 = EdVerifyingKey::from_bytes(&ed).ok()?;
        Some(PublicIdentity { ed25519, mldsa87: b[32..].to_vec() })
    }
}

impl Identity {
    /// Build an identity from 32 bytes of real entropy. The caller sources
    /// this -- in-kernel from RDRAND (the same entropy source `tls.rs`
    /// already uses for its ephemeral X25519 secrets); host tests can pass
    /// any fixed seed. One seed, not two: it's split via HKDF into
    /// domain-separated sub-seeds for each component key, so the caller
    /// still only has to source (and the kernel still only has to persist)
    /// one 32-byte secret. Reusing a seed across two different identities
    /// that ever talk to each other would be catastrophic (identical
    /// signing keys) -- this is long-term secret material, not a session
    /// nonce.
    pub fn from_seed(seed: [u8; 32]) -> Identity {
        let hk = Hkdf::<Sha256>::new(None, &seed);
        let mut ed_seed = [0u8; 32];
        hk.expand(b"lingmsg-id-ed25519-v1", &mut ed_seed)
            .expect("32-byte okm is well within HKDF-SHA256's 8160-byte limit");
        let mut mldsa_seed_bytes = [0u8; 32];
        hk.expand(b"lingmsg-id-mldsa87-v1", &mut mldsa_seed_bytes)
            .expect("32-byte okm is well within HKDF-SHA256's 8160-byte limit");
        let mldsa_seed: MlDsaSeed = mldsa_seed_bytes.into();
        Identity {
            ed25519: EdSigningKey::from_bytes(&ed_seed),
            mldsa87: MlDsaSigningKey::<MlDsa87>::from_seed(&mldsa_seed),
        }
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            ed25519: self.ed25519.verifying_key(),
            mldsa87: self.mldsa87.verifying_key().encode().as_slice().to_vec(),
        }
    }

    pub fn ling_id(&self) -> LingId {
        LingId::from_public(&self.public())
    }

    /// `ed25519_sig (64B) ‖ mldsa87_sig` -- see `verify` for why both are
    /// required, and why the split doesn't need a length prefix.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let ed_sig = self.ed25519.sign(msg);
        let mldsa_sig = self.mldsa87.sign(msg);
        let mldsa_encoded = mldsa_sig.encode();
        let mldsa_bytes = mldsa_encoded.as_slice();
        let mut out = Vec::with_capacity(ED25519_SIG_LEN + mldsa_bytes.len());
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(mldsa_bytes);
        out
    }
}

/// Verifies a hybrid signature: both the Ed25519 and ML-DSA-87 components
/// must be valid. `sig` is `ed25519_sig (64B) ‖ mldsa87_sig` -- the split
/// point is fixed (Ed25519 sigs are always 64 bytes), so the remainder is
/// handed to `EncodedSignature::try_from`, which itself rejects a wrong
/// length rather than this function guessing ML-DSA-87's exact size.
pub fn verify(pk: &PublicIdentity, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() <= ED25519_SIG_LEN {
        return false;
    }
    let (ed_bytes, mldsa_bytes) = sig.split_at(ED25519_SIG_LEN);
    let Ok(ed_sig_arr): Result<[u8; ED25519_SIG_LEN], _> = ed_bytes.try_into() else {
        return false;
    };
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    if pk.ed25519.verify(msg, &ed_sig).is_err() {
        return false;
    }
    let Ok(vk_enc) = MlDsaEncodedVerifyingKey::<MlDsa87>::try_from(pk.mldsa87.as_slice()) else {
        return false;
    };
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&vk_enc);
    let Ok(sig_enc) = MlDsaEncodedSignature::<MlDsa87>::try_from(mldsa_bytes) else {
        return false;
    };
    let Some(mldsa_sig) = MlDsaSignature::<MlDsa87>::decode(&sig_enc) else {
        return false;
    };
    vk.verify(msg, &mldsa_sig).is_ok()
}

/// A public identity's shareable fingerprint: a grouped base32 encoding of
/// `SHA-256(ed25519_pk ‖ mldsa87_pk)[..8]` (64 bits -- collision-negligible
/// for "does this match what my friend read out loud," not a cryptographic
/// commitment on its own; the full hybrid public key is what `handshake.rs`
/// actually verifies against once a friend is added). Binding both
/// component keys means a `LingId` commits to the *whole* hybrid identity,
/// not just its classical half.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LingId(pub String);

impl LingId {
    pub fn from_public(pk: &PublicIdentity) -> LingId {
        let mut h = Sha256::new();
        h.update(pk.ed25519.as_bytes());
        h.update(&pk.mldsa87);
        let digest = h.finalize();
        LingId(base32_grouped(&digest[..8]))
    }
}

/// No `0`/`1`/`I`/`O` -- avoids characters easily confused when read aloud
/// or handwritten, the same reasoning Crockford's base32 uses.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn base32_grouped(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut since_dash = 0u32;
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = (buf >> bits) & 0x1F;
            out.push(ALPHABET[idx as usize] as char);
            since_dash += 1;
            if since_dash == 4 {
                out.push('-');
                since_dash = 0;
            }
        }
    }
    if bits > 0 {
        let idx = (buf << (5 - bits)) & 0x1F;
        out.push(ALPHABET[idx as usize] as char);
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ling_id_is_deterministic_and_alphabet_safe() {
        let id = Identity::from_seed([9u8; 32]);
        let a = id.ling_id();
        let b = LingId::from_public(&id.public());
        assert_eq!(a, b);
        assert!(a.0.chars().all(|c| c == '-' || ALPHABET.contains(&(c as u8))));
    }

    #[test]
    fn different_identities_get_different_ling_ids() {
        let a = Identity::from_seed([1u8; 32]).ling_id();
        let b = Identity::from_seed([2u8; 32]).ling_id();
        assert_ne!(a, b);
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let id = Identity::from_seed([5u8; 32]);
        let sig = id.sign(b"hello");
        assert!(verify(&id.public(), b"hello", &sig));
        assert!(!verify(&id.public(), b"tampered", &sig));
    }

    #[test]
    fn flipping_the_ed25519_component_alone_fails_verification() {
        let id = Identity::from_seed([6u8; 32]);
        let mut sig = id.sign(b"hello");
        sig[0] ^= 0x01; // inside the ed25519 component
        assert!(!verify(&id.public(), b"hello", &sig));
    }

    #[test]
    fn flipping_the_mldsa87_component_alone_fails_verification() {
        let id = Identity::from_seed([7u8; 32]);
        let mut sig = id.sign(b"hello");
        let last = sig.len() - 1; // inside the mldsa87 component
        sig[last] ^= 0x01;
        assert!(!verify(&id.public(), b"hello", &sig));
    }

    #[test]
    fn a_different_identitys_signature_does_not_verify() {
        let a = Identity::from_seed([1u8; 32]);
        let b = Identity::from_seed([2u8; 32]);
        let sig = a.sign(b"hello");
        assert!(!verify(&b.public(), b"hello", &sig));
    }
}
