//! A passphrase-wrapped identity seed: the 32-byte secret an `Identity` is
//! built from, stored encrypted so a copied seed file is useless without the
//! passphrase.
//!
//! The passphrase is stretched with **Argon2id** (memory-hard, so guessing
//! costs memory as well as time) into a 32-byte key, which seals the seed
//! with **XChaCha20-Poly1305**. Format:
//!
//! ```text
//!   "LMVAULT1" (8B) ‖ m_cost KiB (u32 BE) ‖ t_cost (u32 BE) ‖ lanes (u8)
//!   ‖ salt (16B) ‖ nonce (24B) ‖ ciphertext (32B seed + 16B tag)
//! ```
//!
//! The whole header is associated data, so the stored cost parameters can't
//! be quietly lowered. Randomness (salt, nonce) is the caller's, like every
//! other secret in this `no_std` crate. A wrong passphrase and a damaged file
//! look the same: `unwrap_seed` returns `None`.
//!
//! What it doesn't do: protect against a weak passphrase (Argon2id only makes
//! each guess expensive), or against malware that reads the seed out of
//! memory after it's unlocked.

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};

const MAGIC: &[u8; 8] = b"LMVAULT1";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 4 + 4 + 1 + SALT_LEN + NONCE_LEN;
pub const VAULT_LEN: usize = HEADER_LEN + 32 + 16;

/// Argon2id cost: memory in KiB, passes, lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub lanes: u8,
}

/// The recommended setting (OWASP's Argon2id minimum: 19 MiB, 2 passes).
pub const DEFAULT_COST: Cost = Cost { m_kib: 19 * 1024, t: 2, lanes: 1 };
/// The most a stored file may ask for (a hostile file can't make unlocking
/// allocate gigabytes or run for minutes).
pub const MAX_COST: Cost = Cost { m_kib: 256 * 1024, t: 10, lanes: 8 };

fn derive(passphrase: &[u8], salt: &[u8], cost: Cost) -> Option<[u8; 32]> {
    let params = Params::new(cost.m_kib, cost.t, cost.lanes as u32, Some(32)).ok()?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(passphrase, salt, &mut key).ok()?;
    Some(key)
}

/// Seal `seed` under `passphrase`. `salt` and `nonce` must be fresh random
/// bytes (a new pair every time the file is written).
pub fn wrap_seed(seed: &[u8; 32], passphrase: &[u8], salt: [u8; SALT_LEN], nonce: [u8; NONCE_LEN], cost: Cost) -> Vec<u8> {
    let mut out = Vec::with_capacity(VAULT_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&cost.m_kib.to_be_bytes());
    out.extend_from_slice(&cost.t.to_be_bytes());
    out.push(cost.lanes);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = derive(passphrase, &salt, cost).expect("valid Argon2id parameters");
    let ct = XChaCha20Poly1305::new((&key).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: seed, aad: &out })
        .expect("xchacha20poly1305 seal cannot fail on well-formed input");
    out.extend_from_slice(&ct);
    out
}

/// Is this a vault file (as opposed to, say, a legacy plaintext seed)?
pub fn is_vault(data: &[u8]) -> bool {
    data.len() == VAULT_LEN && &data[..8] == MAGIC
}

/// The cost parameters a vault was written with.
pub fn vault_cost(data: &[u8]) -> Option<Cost> {
    if !is_vault(data) {
        return None;
    }
    let m = u32::from_be_bytes(data[8..12].try_into().ok()?);
    let t = u32::from_be_bytes(data[12..16].try_into().ok()?);
    Some(Cost { m_kib: m, t, lanes: data[16] })
}

/// Open a vault. `None` for a wrong passphrase, a damaged or foreign file, or
/// cost parameters beyond `MAX_COST`.
pub fn unwrap_seed(data: &[u8], passphrase: &[u8]) -> Option<[u8; 32]> {
    let cost = vault_cost(data)?;
    if cost.m_kib > MAX_COST.m_kib || cost.t > MAX_COST.t || cost.lanes > MAX_COST.lanes || cost.lanes == 0 {
        return None;
    }
    let (h, ct) = data.split_at(HEADER_LEN);
    let salt = &h[17..17 + SALT_LEN];
    let nonce = &h[17 + SALT_LEN..HEADER_LEN];
    let key = derive(passphrase, salt, cost)?;
    let pt = XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: h }).ok()?;
    pt.try_into().ok()
}

/// A changed passphrase: open with the old, re-seal with the new (fresh salt
/// and nonce from the caller).
pub fn rewrap_seed(data: &[u8], old: &[u8], new: &[u8], salt: [u8; SALT_LEN], nonce: [u8; NONCE_LEN], cost: Cost) -> Option<Vec<u8>> {
    let seed = unwrap_seed(data, old)?;
    Some(wrap_seed(&seed, new, salt, nonce, cost))
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests use a tiny cost so they run fast; the format and checks are the same
    const FAST: Cost = Cost { m_kib: 64, t: 1, lanes: 1 };

    #[test]
    fn round_trip() {
        let seed = [42u8; 32];
        let v = wrap_seed(&seed, b"correct horse", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        assert!(is_vault(&v));
        assert_eq!(v.len(), VAULT_LEN);
        assert_eq!(unwrap_seed(&v, b"correct horse"), Some(seed));
    }

    #[test]
    fn the_wrong_passphrase_fails() {
        let v = wrap_seed(&[7u8; 32], b"right", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        assert_eq!(unwrap_seed(&v, b"wrong"), None);
        assert_eq!(unwrap_seed(&v, b""), None);
    }

    #[test]
    fn the_seed_does_not_appear_in_the_file() {
        let seed = [0xAB; 32];
        let v = wrap_seed(&seed, b"pw", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        assert!(!v.windows(8).any(|w| w == &seed[..8]));
    }

    #[test]
    fn tampering_anywhere_fails() {
        let v = wrap_seed(&[3u8; 32], b"pw", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        for i in [9usize, 17, 30, 50, VAULT_LEN - 1] {
            let mut t = v.clone();
            t[i] ^= 1;
            assert_eq!(unwrap_seed(&t, b"pw"), None, "byte {i}");
        }
    }

    #[test]
    fn lowering_the_stored_cost_is_detected() {
        let v = wrap_seed(&[3u8; 32], b"pw", [1u8; SALT_LEN], [2u8; NONCE_LEN], Cost { m_kib: 128, t: 2, lanes: 1 });
        let mut t = v.clone();
        t[8..12].copy_from_slice(&64u32.to_be_bytes());
        assert_eq!(unwrap_seed(&t, b"pw"), None);
    }

    #[test]
    fn absurd_costs_are_refused_before_any_work() {
        let mut v = wrap_seed(&[3u8; 32], b"pw", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        v[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unwrap_seed(&v, b"pw"), None);
    }

    #[test]
    fn rewrap_changes_the_passphrase() {
        let v = wrap_seed(&[9u8; 32], b"old", [1u8; SALT_LEN], [2u8; NONCE_LEN], FAST);
        let w = rewrap_seed(&v, b"old", b"new", [3u8; SALT_LEN], [4u8; NONCE_LEN], FAST).unwrap();
        assert_eq!(unwrap_seed(&w, b"new"), Some([9u8; 32]));
        assert_eq!(unwrap_seed(&w, b"old"), None);
        assert!(rewrap_seed(&v, b"nope", b"new", [3u8; SALT_LEN], [4u8; NONCE_LEN], FAST).is_none());
    }

    #[test]
    fn not_a_vault() {
        assert!(!is_vault(&[0u8; 32]));
        assert_eq!(unwrap_seed(&[0u8; 32], b"pw"), None);
    }
}
