//! Friend roster: identities you've chosen to trust. Adding a friend means
//! you've compared their `LingId` with them out of band (read aloud,
//! messaged elsewhere, whatever channel you already trust) -- this crate
//! has no way to verify that a name you're adding is who they claim, only
//! to guarantee that once added, `handshake.rs` will refuse to complete a
//! session with anyone who doesn't hold that exact identity's private key
//! (both its Ed25519 and ML-DSA-87 halves -- see `identity.rs`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::identity::{LingId, PublicIdentity};

pub struct Friend {
    pub handle: String,
    pub ling_id: LingId,
    pub public_identity: PublicIdentity,
}

pub struct Roster {
    pub friends: Vec<Friend>,
}

impl Roster {
    pub const fn new() -> Roster {
        Roster { friends: Vec::new() }
    }

    /// No-op if this exact identity is already a friend (re-adding is
    /// harmless, not an error).
    pub fn add(&mut self, handle: String, public_identity: PublicIdentity) {
        if self.find(&public_identity).is_some() {
            return;
        }
        let ling_id = LingId::from_public(&public_identity);
        self.friends.push(Friend { handle, ling_id, public_identity });
    }

    pub fn remove(&mut self, public_identity: &PublicIdentity) {
        self.friends.retain(|f| &f.public_identity != public_identity);
    }

    pub fn find(&self, public_identity: &PublicIdentity) -> Option<&Friend> {
        self.friends.iter().find(|f| &f.public_identity == public_identity)
    }

    pub fn find_by_ling_id(&self, ling_id: &LingId) -> Option<&Friend> {
        self.friends.iter().find(|f| &f.ling_id == ling_id)
    }

    /// Re-label the friend with this stable identity (used when a peer changes
    /// their nick -- the identity is unchanged, only the display handle moves).
    /// Returns true if a friend was found and renamed.
    pub fn rename_by_ling_id(&mut self, ling_id: &LingId, new_handle: &str) -> bool {
        if let Some(f) = self.friends.iter_mut().find(|f| &f.ling_id == ling_id) {
            f.handle = new_handle.to_string();
            true
        } else {
            false
        }
    }

    /// Is `handle` already taken by a *different* identity in the roster?
    /// (Case-insensitive.) Used to reject a duplicate nick.
    pub fn handle_taken_by_other(&self, handle: &str, me: &LingId) -> bool {
        self.friends.iter().any(|f| &f.ling_id != me && f.handle.eq_ignore_ascii_case(handle))
    }
}

impl Default for Roster {
    fn default() -> Self {
        Roster::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use alloc::string::ToString;

    #[test]
    fn add_find_remove_round_trip() {
        let bob = Identity::from_seed([2u8; 32]);
        let mut roster = Roster::new();
        roster.add("bob".to_string(), bob.public());
        assert!(roster.find(&bob.public()).is_some());
        assert!(roster.find_by_ling_id(&bob.ling_id()).is_some());
        roster.remove(&bob.public());
        assert!(roster.find(&bob.public()).is_none());
    }

    #[test]
    fn adding_the_same_identity_twice_does_not_duplicate() {
        let bob = Identity::from_seed([2u8; 32]);
        let mut roster = Roster::new();
        roster.add("bob".to_string(), bob.public());
        roster.add("bob-again".to_string(), bob.public());
        assert_eq!(roster.friends.len(), 1);
        assert_eq!(roster.friends[0].handle, "bob");
    }
}
