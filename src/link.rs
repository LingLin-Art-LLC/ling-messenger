//! `lingmsg://` friend links: a friend's full hybrid public identity, their
//! handle and (optionally) a `host:port` to dial, as one pasteable string --
//! so a friend can be added from a message, a QR code or a web page instead
//! of only by LAN discovery.
//!
//! Layout, before encoding: `version (1B = 1) ‖ handle_len (1B) ‖ handle ‖
//! addr_len (1B) ‖ addr ‖ public identity (see `PublicIdentity::to_bytes`) ‖
//! check (4B)`, where `check` is the first four bytes of SHA-256 over
//! everything before it. The whole thing is written as unpadded base64url
//! after the `lingmsg://` prefix.
//!
//! What the check is and isn't: it catches a link mangled by copy-paste
//! (a lost character, a wrapped line). It is **not** authentication -- anyone
//! can make a valid link for any key. Whoever you got the link from is who
//! you're trusting; compare the friend's `LingId` (shown on both sides) over
//! a channel you already trust, exactly as for a LAN-discovered friend.

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::identity::{LingId, PublicIdentity};

pub const SCHEME: &str = "lingmsg://";
const VERSION: u8 = 1;

/// A decoded friend link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriendLink {
    pub handle: String,
    /// `host:port` to dial, if the sender gave one (empty otherwise).
    pub addr: String,
    pub public_identity: PublicIdentity,
}

impl FriendLink {
    pub fn ling_id(&self) -> LingId {
        LingId::from_public(&self.public_identity)
    }
}

/// Make a link. `handle` and `addr` are cut to 64 bytes (at a character
/// boundary) to keep links bounded.
pub fn encode(handle: &str, addr: &str, public_identity: &PublicIdentity) -> String {
    let handle = clip(handle, 64);
    let addr = clip(addr, 64);
    let mut raw = Vec::new();
    raw.push(VERSION);
    raw.push(handle.len() as u8);
    raw.extend_from_slice(handle.as_bytes());
    raw.push(addr.len() as u8);
    raw.extend_from_slice(addr.as_bytes());
    raw.extend_from_slice(&public_identity.to_bytes());
    let check = Sha256::digest(&raw);
    raw.extend_from_slice(&check[..4]);
    let mut out = String::from(SCHEME);
    out.push_str(&b64url_encode(&raw));
    out
}

/// Read a link (surrounding whitespace and line breaks inside it are
/// ignored, so a wrapped link still works). `None` if it isn't a valid,
/// intact `lingmsg://` link.
pub fn decode(link: &str) -> Option<FriendLink> {
    let s: String = link.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let body = s.strip_prefix(SCHEME)?;
    let raw = b64url_decode(body)?;
    if raw.len() < 1 + 1 + 1 + 33 + 4 || raw[0] != VERSION {
        return None;
    }
    let (data, check) = raw.split_at(raw.len() - 4);
    if Sha256::digest(data)[..4] != *check {
        return None;
    }
    let mut i = 1;
    let hl = data[i] as usize;
    i += 1;
    let handle = core::str::from_utf8(data.get(i..i + hl)?).ok()?;
    i += hl;
    let al = *data.get(i)? as usize;
    i += 1;
    let addr = core::str::from_utf8(data.get(i..i + al)?).ok()?;
    i += al;
    let public_identity = PublicIdentity::from_bytes(data.get(i..)?)?;
    Some(FriendLink { handle: handle.into(), addr: addr.into(), public_identity })
}

fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 4 / 3 + 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(B64[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    out
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes = s.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * k);
        }
        for k in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * k)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn round_trip() {
        let id = Identity::from_seed([5u8; 32]);
        let link = encode("lin", "203.0.113.7:4840", &id.public());
        assert!(link.starts_with(SCHEME));
        let f = decode(&link).expect("decodes");
        assert_eq!(f.handle, "lin");
        assert_eq!(f.addr, "203.0.113.7:4840");
        assert_eq!(f.public_identity, id.public());
        assert_eq!(f.ling_id(), id.ling_id());
    }

    #[test]
    fn no_address_and_unicode_handle() {
        let id = Identity::from_seed([6u8; 32]);
        let f = decode(&encode("灵 ✨", "", &id.public())).unwrap();
        assert_eq!(f.handle, "灵 ✨");
        assert_eq!(f.addr, "");
    }

    #[test]
    fn a_wrapped_link_still_reads() {
        let id = Identity::from_seed([7u8; 32]);
        let link = encode("x", "", &id.public());
        let wrapped: String = link.chars().enumerate().flat_map(|(i, c)| if i > 0 && i % 60 == 0 { alloc::vec!['\n', c] } else { alloc::vec![c] }).collect();
        assert_eq!(decode(&wrapped).unwrap().public_identity, id.public());
    }

    #[test]
    fn a_mangled_link_is_rejected() {
        let id = Identity::from_seed([8u8; 32]);
        let link = encode("lin", "", &id.public());
        // change one character in the middle
        let mut b = link.clone().into_bytes();
        let mid = b.len() / 2;
        b[mid] = if b[mid] == b'A' { b'B' } else { b'A' };
        assert!(decode(core::str::from_utf8(&b).unwrap()).is_none());
        // drop a character
        let mut short = link.clone();
        short.remove(mid);
        assert!(decode(&short).is_none());
        // wrong scheme, garbage
        assert!(decode(&link.replace(SCHEME, "http://")).is_none());
        assert!(decode("lingmsg://!!!").is_none());
        assert!(decode("lingmsg://").is_none());
    }

    #[test]
    fn base64url_round_trips_every_length() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)).unwrap(), data, "length {n}");
        }
    }

    #[test]
    fn long_fields_are_clipped_at_a_character_boundary() {
        let id = Identity::from_seed([9u8; 32]);
        let long: String = core::iter::repeat('é').take(50).collect();
        let f = decode(&encode(&long, "", &id.public())).unwrap();
        assert!(f.handle.len() <= 64);
        assert!(f.handle.chars().all(|c| c == 'é'));
    }
}
