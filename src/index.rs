//! The front-end's indexes, all in one stable map at `layout::INDEXES` (docs/STORAGE.md).
//!
//! Every key starts with a 1-byte tag that names its index; the rest is the key within that
//! index. Text keys keep their order as bytes, so a range over one tag walks one index in order.
//! The value is a pair of numbers; an index that needs less leaves the rest at 0.
//!
//! One map instead of ten: each virtual memory takes a whole 8 MiB bucket even when empty.

use std::borrow::Cow;
use std::ops::Range;

use ic_stable_structures::storable::Bound;
use ic_stable_structures::{StableBTreeMap, Storable};

use crate::store::Mem;

/// SHA-256 of queue, sender key, `str` and signature, each length prefixed as Epicmail's SQLite
/// store hashes them → id of the waiting message.
pub(crate) const DEDUPE: u8 = 1;
/// `"<queue> <sender key>"` → waiting messages from that sender in that queue.
pub(crate) const SENDER_COUNTS: u8 = 2;
/// `"<txid> <queue> <id, 20 digits>"`: the waiting messages of each transaction.
pub(crate) const TXID: u8 = 3;
/// `"<receiver> <created ns, 20 digits> <txid>"`: tombstones the receiver has not acknowledged.
pub(crate) const PENDING_CANCELS: u8 = 4;
/// `"<first slate ns, 20 digits> <txid>"`: transactions with no slate from the other party yet.
pub(crate) const UNANSWERED: u8 = 5;
/// `/v1` proof key → expiry ns: proofs used once.
pub(crate) const USED_CHALLENGES: u8 = 6;
/// SHA-256 of peer (length prefixed) and frame → forward id.
pub(crate) const FORWARD_DEDUPE: u8 = 7;
/// `"<peer> <id, 20 digits>"` → `(next attempt ns, expires ns)`: the forwards of each peer.
pub(crate) const FORWARD_PEERS: u8 = 8;
/// peer → forwards waiting for it.
pub(crate) const FORWARD_PEER_COUNTS: u8 = 9;
/// `"<kind><expires ns, 20 digits> <key>"`: when tombstones (`t`), transaction links (`l`) and
/// used `/v1` proofs (`c`) expire, so the sweep finds the due ones without a scan.
pub(crate) const EXPIRIES: u8 = 10;

pub(crate) const EXPIRY_TOMBSTONE: char = 't';
pub(crate) const EXPIRY_TXLINK: char = 'l';
pub(crate) const EXPIRY_CHALLENGE: char = 'c';

/// A tag, then the key within that index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct IxKey(Vec<u8>);

impl IxKey {
    pub(crate) fn new(tag: u8, key: &[u8]) -> Self {
        let mut v = Vec::with_capacity(1 + key.len());
        v.push(tag);
        v.extend_from_slice(key);
        Self(v)
    }

    fn text(tag: u8, key: String) -> Self {
        Self::new(tag, key.as_bytes())
    }

    /// The key within its index, as text. Text keys are ASCII; a digest key reads as "".
    pub(crate) fn key_text(&self) -> &str {
        std::str::from_utf8(&self.0[1..]).unwrap_or_default()
    }

    /// The first key after every key that starts with this one.
    fn successor(&self) -> Self {
        let mut v = self.0.clone();
        while v.last() == Some(&0xFF) {
            v.pop();
        }
        // Tags are below 0xFF, so `v` keeps at least the tag.
        *v.last_mut().expect("a tag") += 1;
        Self(v)
    }
}

impl Storable for IxKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.0)
    }
    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Self(bytes.into_owned())
    }
    const BOUND: Bound = Bound::Unbounded;
}

// The keys of each index.

pub(crate) fn dedupe_key(digest: &[u8; 32]) -> IxKey {
    IxKey::new(DEDUPE, digest)
}

pub(crate) fn forward_dedupe_key(digest: &[u8; 32]) -> IxKey {
    IxKey::new(FORWARD_DEDUPE, digest)
}

pub(crate) fn sender_key(queue: &str, sender: &str) -> IxKey {
    IxKey::text(SENDER_COUNTS, format!("{queue} {sender}"))
}

pub(crate) fn txid_key(txid: &str, queue: &str, id: u64) -> IxKey {
    IxKey::text(TXID, format!("{txid} {queue} {id:020}"))
}

/// The waiting messages of `txid`, or with `queue` those in one queue.
pub(crate) fn txid_prefix(txid: &str, queue: Option<&str>) -> IxKey {
    match queue {
        Some(q) => IxKey::text(TXID, format!("{txid} {q} ")),
        None => IxKey::text(TXID, format!("{txid} ")),
    }
}

pub(crate) fn pending_key(receiver: &str, created_ns: u64, txid: &str) -> IxKey {
    IxKey::text(PENDING_CANCELS, format!("{receiver} {created_ns:020} {txid}"))
}

pub(crate) fn pending_prefix(receiver: &str) -> IxKey {
    IxKey::text(PENDING_CANCELS, format!("{receiver} "))
}

pub(crate) fn unanswered_key(at_ns: u64, txid: &str) -> IxKey {
    IxKey::text(UNANSWERED, format!("{at_ns:020} {txid}"))
}

/// The unanswered transactions started at or before `before_ns`.
pub(crate) fn unanswered_upto(before_ns: u64) -> Range<IxKey> {
    IxKey::new(UNANSWERED, b"")..IxKey::text(UNANSWERED, format!("{before_ns:020}~"))
}

pub(crate) fn challenge_key(key: &str) -> IxKey {
    IxKey::new(USED_CHALLENGES, key.as_bytes())
}

pub(crate) fn forward_peer_key(peer: &str, id: u64) -> IxKey {
    IxKey::text(FORWARD_PEERS, format!("{peer} {id:020}"))
}

/// The forwards of `peer`, or of every peer.
pub(crate) fn forward_peer_prefix(peer: Option<&str>) -> IxKey {
    match peer {
        Some(p) => IxKey::text(FORWARD_PEERS, format!("{p} ")),
        None => IxKey::new(FORWARD_PEERS, b""),
    }
}

pub(crate) fn peer_count_key(peer: &str) -> IxKey {
    IxKey::new(FORWARD_PEER_COUNTS, peer.as_bytes())
}

pub(crate) fn expiry_key(kind: char, expires_ns: u64, key: &str) -> IxKey {
    IxKey::text(EXPIRIES, format!("{kind}{expires_ns:020} {key}"))
}

pub(crate) fn expiry_prefix(kind: char) -> IxKey {
    IxKey::text(EXPIRIES, kind.to_string())
}

/// The map. Values are `(n, m)`; one-number indexes use `n`, sets store `(0, 0)`.
pub(crate) struct Indexes(StableBTreeMap<IxKey, (u64, u64), Mem>);

impl Indexes {
    pub(crate) fn init(memory: Mem) -> Self {
        Self(StableBTreeMap::init(memory))
    }

    pub(crate) fn get(&self, k: &IxKey) -> Option<u64> {
        self.0.get(k).map(|(n, _)| n)
    }

    pub(crate) fn contains(&self, k: &IxKey) -> bool {
        self.0.contains_key(k)
    }

    pub(crate) fn insert(&mut self, k: IxKey, n: u64) {
        self.0.insert(k, (n, 0));
    }

    pub(crate) fn insert_pair(&mut self, k: IxKey, v: (u64, u64)) {
        self.0.insert(k, v);
    }

    pub(crate) fn mark(&mut self, k: IxKey) {
        self.0.insert(k, (0, 0));
    }

    pub(crate) fn remove(&mut self, k: &IxKey) {
        self.0.remove(k);
    }

    /// Removes `k` only while it still points at `id`.
    pub(crate) fn remove_if(&mut self, k: &IxKey, id: u64) {
        if self.get(k) == Some(id) {
            self.0.remove(k);
        }
    }

    /// Counts one more under `k`.
    pub(crate) fn count_up(&mut self, k: IxKey) {
        let n = self.get(&k).unwrap_or(0);
        self.0.insert(k, (n + 1, 0));
    }

    /// Counts one less under `k`, dropping it at zero.
    pub(crate) fn count_down(&mut self, k: IxKey) {
        match self.get(&k).unwrap_or(0) {
            0 | 1 => self.0.remove(&k),
            n => self.0.insert(k, (n - 1, 0)),
        };
    }

    /// The entries whose key starts with `prefix`, in order.
    pub(crate) fn prefix(&self, prefix: IxKey) -> impl Iterator<Item = (IxKey, (u64, u64))> + '_ {
        let end = prefix.successor();
        self.range(prefix..end)
    }

    pub(crate) fn range(&self, r: Range<IxKey>) -> impl Iterator<Item = (IxKey, (u64, u64))> + '_ {
        self.0.range(r).map(|e| (e.key().clone(), e.value()))
    }

    /// Entries in the index `tag`.
    pub(crate) fn count(&self, tag: u8) -> u64 {
        self.prefix(IxKey::new(tag, b"")).count() as u64
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.0.clear_new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_stays_inside_its_index() {
        let mut ix = Indexes::init(
            ic_stable_structures::memory_manager::MemoryManager::init(ic_stable_structures::DefaultMemoryImpl::default())
                .get(crate::layout::INDEXES),
        );
        ix.insert(dedupe_key(&[0xFF; 32]), 1);
        ix.insert(dedupe_key(&[0; 32]), 2);
        ix.mark(IxKey::new(SENDER_COUNTS, b""));
        ix.mark(txid_key("ab", "q", 1));
        ix.mark(txid_key("ab", "q", 2));
        ix.mark(txid_key("abc", "q", 3));
        assert_eq!(ix.count(DEDUPE), 2, "a digest of 0xFF bytes is still in its index");
        assert_eq!(ix.count(SENDER_COUNTS), 1);
        let ab: Vec<String> = ix.prefix(txid_prefix("ab", None)).map(|(k, _)| k.key_text().to_string()).collect();
        assert_eq!(ab, ["ab q 00000000000000000001", "ab q 00000000000000000002"]);
        ix.count_up(peer_count_key("p"));
        ix.count_up(peer_count_key("p"));
        ix.count_down(peer_count_key("p"));
        assert_eq!(ix.get(&peer_count_key("p")), Some(1));
        ix.count_down(peer_count_key("p"));
        assert!(!ix.contains(&peer_count_key("p")));
    }
}
