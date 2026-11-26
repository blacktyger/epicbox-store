//! The stable-memory layout: memory ids and versioned records (docs/STORAGE.md).
//!
//! Every record is a Candid variant with one case per version. A field added later is an `opt`
//! field in the same version, which older bytes decode as `null`, so adding one needs no
//! migration. A change that cannot be expressed that way adds a version case, and the code reads
//! both.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Deserialize, Principal};
use ic_stable_structures::Storable;
use ic_stable_structures::memory_manager::MemoryId;
use ic_stable_structures::storable::Bound;

use crate::store::Counters;

/// `MetaRecord`: settings, counters and the id and change sequences.
pub const META: MemoryId = MemoryId::new(0);
/// `u64` id → `MessageRecord`: messages kept in a mailbox here.
pub const MESSAGES: MemoryId = MemoryId::new(1);
/// `u64` id → `ForwardRecord`: messages waiting to be sent to another relay. Same id space as
/// `MESSAGES`, so `pull_outbound` and `outbound_done` ids keep their meaning.
pub const FORWARDS: MemoryId = MemoryId::new(2);
/// `QueueKey` → `Stamp` (posted ns, sender key): the messages of each mailbox, in order.
pub const QUEUE_INDEX: MemoryId = MemoryId::new(3);
/// queue → number of entries in `QUEUE_INDEX`.
pub const QUEUE_SIZES: MemoryId = MemoryId::new(4);
/// address key → owning principal (`claim`).
pub const OWNERS: MemoryId = MemoryId::new(5);
/// Dedupe digests: hex digest of signature and `str` → `(id, taken at ns)`.
pub const SEEN: MemoryId = MemoryId::new(6);
/// sender key → `(window start ns, posts)`: the hourly HTTPS limit.
pub const HTTP_RATE: MemoryId = MemoryId::new(7);
/// Change log: sequence number → `Stamp` (at ns, queue), one entry per message put in a local queue.
pub const CHANGES: MemoryId = MemoryId::new(8);
/// txid → `TombstoneRecord`: cancelled transactions, kept for the retention.
pub const TOMBSTONES: MemoryId = MemoryId::new(9);
/// txid → `TxLinkRecord`: participant keys, remote endpoints and the round trip of a transaction.
pub const TXLINKS: MemoryId = MemoryId::new(10);
/// Front-end change log: sequence number → `ChangeRecord`, puts and removals by every writer.
pub const FE_LOG: MemoryId = MemoryId::new(11);
/// Dedupe of waiting messages: SHA-256 of queue, sender key, `str` and signature, each length
/// prefixed as Epicmail's SQLite store hashes them → id.
pub const DEDUPE: MemoryId = MemoryId::new(12);
/// `"<queue> <sender key>"` → waiting messages from that sender in that queue.
pub const SENDER_COUNTS: MemoryId = MemoryId::new(13);
/// `"<txid> <queue> <id, 20 digits>"`: the waiting messages of each transaction.
pub const TXID_INDEX: MemoryId = MemoryId::new(14);
/// `"<receiver> <created ns, 20 digits> <txid>"`: tombstones the receiver has not acknowledged.
pub const PENDING_CANCELS: MemoryId = MemoryId::new(15);
/// `"<first slate ns, 20 digits> <txid>"`: transactions with no slate from the other party yet.
pub const UNANSWERED: MemoryId = MemoryId::new(16);
/// `/v1` proof key → expiry ns: proofs used once.
pub const USED_CHALLENGES: MemoryId = MemoryId::new(17);
/// Dedupe of forwards: SHA-256 of peer (length prefixed) and frame → forward id.
pub const FORWARD_DEDUPE: MemoryId = MemoryId::new(18);
/// `"<peer> <id, 20 digits>"` → `(next attempt ns, expires ns)`: the forwards of each peer, in order.
pub const FORWARD_PEERS: MemoryId = MemoryId::new(19);
/// peer → number of forwards waiting for it.
pub const FORWARD_PEER_COUNTS: MemoryId = MemoryId::new(20);
/// `"<kind><expires ns, 20 digits> <key>"`: when tombstones (`t`), transaction links (`l`) and
/// used `/v1` proofs (`c`) expire, so the sweep finds the due ones without a scan.
pub const EXPIRIES: MemoryId = MemoryId::new(21);

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct MetaV1 {
    pub next_id: u64,
    /// Bumped on every insert into a local queue; the cursor of `changes_since`.
    pub seq: u64,
    pub posters: BTreeSet<Principal>,
    pub operators: BTreeSet<Principal>,
    pub poster_added_by: BTreeMap<Principal, Principal>,
    pub local_domains: BTreeSet<String>,
    pub counters: Counters,
    pub duplicates: u64,
    /// Sum of the `str` lengths of the messages and forwards held.
    pub bytes: u64,
    /// Principals allowed the `fe_*` methods. Added in api_version 1.
    pub frontends: Option<BTreeSet<Principal>>,
    /// The store byte cap, counted against `bytes`. `None`: `DEFAULT_MAX_BYTES`.
    pub max_bytes: Option<u64>,
    /// The sequence of `FE_LOG`, bumped on every put and removal.
    pub fe_seq: Option<u64>,
    /// The version of the indexes at ids 12 to 21. `None`: not built yet (a store from before
    /// api_version 1); `State::open` builds them from the messages and forwards.
    pub indexes: Option<u32>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum MetaRecord {
    V1(MetaV1),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct MessageV1 {
    /// The canonical base58 key text of the mailbox.
    pub queue: String,
    /// The canonical base58 key text of `from`.
    pub sender: String,
    pub from: String,
    pub to: String,
    pub str: String,
    pub signature: String,
    pub posted_ns: u64,
    pub expires_ns: u64,
    pub poster: Principal,
    pub txid: Option<String>,
    pub txidsig: Option<String>,
    /// The sender's mailbox, `domain:port`.
    pub remote_endpoint: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum MessageRecord {
    V1(MessageV1),
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    PostSlate,
    CancelTx,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct ForwardV1 {
    /// `domain:port` of the relay it goes to.
    pub peer: String,
    pub kind: ForwardKind,
    /// The JSON frame sent as is: `{"type":"PostSlate","from":..,"to":..,"str":..,"signature":..}`.
    pub frame: String,
    pub txid: Option<String>,
    pub attempts: u32,
    pub next_at_ns: u64,
    pub created_ns: u64,
    pub expires_ns: u64,
    pub poster: Principal,
    /// What the last failed or deferred attempt said.
    pub last_error: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum ForwardRecord {
    V1(ForwardV1),
}

macro_rules! candid_storable {
    ($($t:ty),*) => {$(
        impl Storable for $t {
            fn to_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(candid::encode_one(self).expect("encode record"))
            }
            fn into_bytes(self) -> Vec<u8> {
                candid::encode_one(&self).expect("encode record")
            }
            fn from_bytes(bytes: Cow<[u8]>) -> Self {
                candid::decode_one(&bytes).expect("decode record")
            }
            const BOUND: Bound = Bound::Unbounded;
        }
    )*};
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct TombstoneV1 {
    pub participants: Vec<String>,
    pub receiver: Option<String>,
    pub acknowledged: bool,
    pub created_ns: u64,
    /// The peers a CancelTx was queued for under this txid: each is queued once, ever.
    pub cancel_peers: BTreeSet<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum TombstoneRecord {
    V1(TombstoneV1),
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct TxLinkV1 {
    /// Participant keys, sorted.
    pub participants: BTreeSet<String>,
    /// Remote mailboxes, `domain:port`, sorted.
    pub endpoints: BTreeSet<String>,
    /// The sender of the first slate stored under the txid, and when.
    pub origin: Option<(String, u64)>,
    /// When the other party's first slate was stored.
    pub answered_ns: Option<u64>,
    pub created_ns: u64,
    /// The retention after the last link was added; the sweep removes the record then.
    pub expires_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum TxLinkRecord {
    V1(TxLinkV1),
}

/// A message as the front-end mirror holds it: everything but the body.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct LoggedPut {
    pub id: u64,
    pub queue: String,
    pub sender_key: String,
    pub txid: Option<String>,
    pub bytes: u32,
    pub posted_ns: u64,
    pub expires_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum LoggedChange {
    Put(LoggedPut),
    Removed { queue: String, id: u64 },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct ChangeV1 {
    pub at_ns: u64,
    pub change: LoggedChange,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum ChangeRecord {
    V1(ChangeV1),
}

candid_storable!(MetaRecord, MessageRecord, ForwardRecord, TombstoneRecord, TxLinkRecord, ChangeRecord);

/// A message in a mailbox: ordered by queue, then id. Bytes: the id (8, big-endian), then the queue.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct QueueKey {
    pub queue: String,
    pub id: u64,
}

/// A time and a key text. Bytes: the time (8, big-endian), then the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub at: u64,
    pub text: String,
}

fn u64_then_text(n: u64, text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + text.len());
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

fn split_u64_text(bytes: &[u8]) -> (u64, String) {
    let (n, text) = bytes.split_at(8);
    (u64::from_be_bytes(n.try_into().expect("8 bytes")), String::from_utf8(text.to_vec()).expect("utf-8"))
}

impl Storable for QueueKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(u64_then_text(self.id, &self.queue))
    }
    fn into_bytes(self) -> Vec<u8> {
        u64_then_text(self.id, &self.queue)
    }
    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let (id, queue) = split_u64_text(&bytes);
        Self { queue, id }
    }
    const BOUND: Bound = Bound::Unbounded;
}

impl Storable for Stamp {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(u64_then_text(self.at, &self.text))
    }
    fn into_bytes(self) -> Vec<u8> {
        u64_then_text(self.at, &self.text)
    }
    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let (at, text) = split_u64_text(&bytes);
        Self { at, text }
    }
    const BOUND: Bound = Bound::Unbounded;
}
