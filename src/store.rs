//! The store's logic, free of ic-cdk so it runs in native tests.

use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Deserialize, Principal};
use ic_stable_structures::memory_manager::{MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap, StableCell, Storable};
use epicmail_core::address::parse_address;
use epicmail_core::post::{PostReq, check_envelope, route};
use epicmail_core::{refusal, sig, tx};
use sha2::{Digest, Sha256};

use crate::layout::{
    self, ChangeRecord, ForwardKind, ForwardRecord, ForwardV1, MessageRecord, MessageV1, MetaRecord, MetaV1, QueueKey,
    Stamp, TombstoneRecord, TxLinkRecord,
};

/// Messages live 7 days, the retention Epicbox relays use.
pub const TTL_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
/// How old a challenge may be when a pull presents it.
pub const CHALLENGE_WINDOW_S: u64 = 20 * 60;
/// Challenges are `eicp-<unix seconds>-<16 hex>`: wallets accept only `[A-Za-z0-9_-]`, at most 64 bytes.
pub const CHALLENGE_PREFIX: &str = "eicp-";
pub const CLAIM_PREFIX: &str = "epicbox-icp claim ";
pub const MAX_STR: usize = 128 * 1024;
pub const MAX_PENDING_PER_QUEUE: usize = 200;
pub const MAX_PENDING_PER_SENDER_AND_QUEUE: usize = 20;
pub const MAX_MESSAGES: usize = 50_000;
pub const MAX_PULL: u32 = 50;
/// A message for another relay is tried this many times, with growing pauses, then dropped.
pub const MAX_FORWARD_ATTEMPTS: u32 = 8;
const FORWARD_BACKOFF_NS: u64 = 15 * 1_000_000_000;
/// The most a pull reply carries, below the 2 MiB reply limit with room for Candid and HTTP framing.
pub const REPLY_BYTES: usize = 1536 * 1024;
/// The most change-log entries one `changes_since` reads.
pub const MAX_CHANGES: usize = 1000;

/// The store byte cap until a controller sets one: `str` bytes of messages and forwards held.
pub const DEFAULT_MAX_BYTES: u64 = 1 << 30;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PostSlate {
    pub from: String,
    pub to: String,
    pub str: String,
    pub signature: String,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct SignedPull {
    /// The base58 key, with or without `@domain`.
    pub address: String,
    pub challenge: String,
    /// DER hex ECDSA over SHA-256 of `challenge`, as `Subscribe` sends it.
    pub signature: String,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct SignedMade {
    pub address: String,
    pub epicboxmsgid: String,
    pub signature: String,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct OwnerPull {
    pub address: String,
    pub limit: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Delivery {
    pub epicboxmsgid: String,
    pub from: String,
    pub str: String,
    pub signature: String,
    pub posted_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Stored {
    pub queue: String,
    pub sender: String,
    pub from: String,
    pub to: String,
    pub str: String,
    pub signature: String,
    pub posted_ns: u64,
    pub poster: Principal,
    /// `Some("domain:port")` when the message is for another relay and waits to be forwarded.
    pub relay: Option<String>,
    pub attempts: u32,
    pub retry_after_ns: u64,
}

/// A message the front-ends deliver to another relay, unchanged, as the public relay does.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Outbound {
    pub id: String,
    pub relay: String,
    pub from: String,
    pub to: String,
    pub str: String,
    pub signature: String,
    pub attempts: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct ForwardFailure {
    pub id: String,
    pub error: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Counters {
    pub posted: u64,
    pub made: u64,
    pub expired: u64,
    pub refused: u64,
    pub forwarded: u64,
    pub forward_failed: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct StatsView {
    pub messages: u64,
    pub queues: u64,
    pub bytes: u64,
    pub owners: u64,
    pub posters: u64,
    pub outbound: u64,
    pub local_domains: Vec<String>,
    pub counters: Counters,
}

/// The whole state as the heap version (up to ad7d370) saved it to stable memory with
/// `stable_save` before an upgrade. Read once, by the first upgrade to the stable layout.
#[derive(CandidType, Deserialize, Default)]
pub struct LegacyState {
    pub next_id: u64,
    pub messages: BTreeMap<u64, Stored>,
    pub queues: BTreeMap<String, BTreeSet<u64>>,
    pub posters: BTreeSet<Principal>,
    pub owners: BTreeMap<String, Principal>,
    pub counters: Counters,
    /// The `domain:port` names this store answers for. A post whose `str.destination` names
    /// another is forwarded there. Empty: everything is kept here.
    pub local_domains: BTreeSet<String>,
    pub outbound: BTreeSet<u64>,
    /// Posts already taken, by digest of signature and `str`, with when they came. A post that
    /// arrives again, from a retry or from more than one route, gets the first id back instead of
    /// a second copy. Kept for the retention period.
    pub seen: Option<BTreeMap<String, (u64, u64)>>,
    pub counters_extra: Option<CountersExtra>,
    /// HTTPS posts per sender key in the current hour: (window start, count).
    pub http_rate: Option<BTreeMap<String, (u64, u32)>>,
    /// Principals allowed the routine settings: adding a poster or a local domain, and removing
    /// the posters they added themselves. Changing this list stays with the controllers.
    pub operators: Option<BTreeSet<Principal>>,
    /// Poster to the operator who added it. Posters without an entry (older ones, and those a
    /// controller added) can only be removed by a controller.
    pub poster_added_by: Option<BTreeMap<Principal, Principal>>,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default)]
pub struct CountersExtra {
    pub duplicates: u64,
}

/// A post that passed `check_slate`: who signed it and where it goes.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckedSlate {
    /// The key in `from`, whose signature over `str` was verified.
    pub sender: Key,
    /// The mailbox: the key in `str.destination.public_key`.
    pub queue: String,
    /// `domain:port` from `str.destination`.
    pub relay: String,
}

/// The checks on a post that need no state, by Epicmail's rules (`epicmail_core::post`): the size
/// of `str`, the addresses in `from` and `to`, the signature over `str` by the key in `from`, the
/// 3.1.0 fields when `txid` is given, and the destination in `str`. The refusal texts are the
/// stock relay's.
pub fn check_slate(slate: &PostSlate) -> Result<CheckedSlate, String> {
    check_slate_tx(slate, None).map(|(checked, _)| checked)
}

/// `check_slate` with the 3.1.0 fields: `Some((txid, txidsig))` checks both, as a PostSlate frame
/// carrying them is checked. Returns the txid and its signature when they passed.
pub fn check_slate_tx(
    slate: &PostSlate,
    tx_fields: Option<(Option<String>, Option<String>)>,
) -> Result<(CheckedSlate, Option<(String, String)>), String> {
    let (txid, txidsig) = tx_fields.clone().unwrap_or_default();
    let req = PostReq {
        from: Some(slate.from.clone()),
        to: Some(slate.to.clone()),
        str_: Some(slate.str.clone()),
        signature: Some(slate.signature.clone()),
        txid: txid.map(serde_json::Value::String),
        txidsig: txidsig.map(serde_json::Value::String),
    };
    let envelope = check_envelope(req, MAX_STR, tx_fields.is_some()).map_err(|r| r.text())?;
    let dest = route(&envelope.body).map_err(|r| r.text())?;
    let sender = key_of(&envelope.from.public_key).map_err(|_| refusal::wrong_address(&slate.from, &slate.to))?;
    let tx = envelope.txid.zip(envelope.txidsig);
    Ok((CheckedSlate { sender, queue: dest.dest_key, relay: format!("{}:{}", dest.dest_domain, dest.dest_port) }, tx))
}

/// An acknowledgement's check, which needs no state: the address key signed the message id.
pub fn check_made(made: &SignedMade) -> Result<Key, String> {
    let key = decode_key(&made.address)?;
    if !signed_by(&key, &made.epicboxmsgid, &made.signature) {
        return Err("InvalidSignature".into());
    }
    Ok(key)
}

/// A claim's check, which needs no state: the address key signed `epicbox-icp claim <owner>`.
pub fn check_claim(address: &str, signature: &str, owner: &Principal) -> Result<Key, String> {
    let key = decode_key(address)?;
    if !signed_by(&key, &format!("{CLAIM_PREFIX}{}", owner.to_text()), signature) {
        return Err("InvalidSignature".into());
    }
    Ok(key)
}

/// How a post arrived. Over HTTPS anyone may post, so more limits apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// `post`, from a poster (a front-end or a canister) or a controller.
    Poster,
    /// `POST /v1/post`, from anyone.
    Https,
}

/// What `check_post` found a post to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Taken before, under this id: the post gets the same id back.
    Duplicate(u64),
    /// New. `local`: kept in a mailbox here; otherwise queued for another relay.
    New { local: bool },
}

const HOUR_NS: u64 = 3600 * 1_000_000_000;

fn post_digest(slate: &PostSlate) -> String {
    let mut h = Sha256::new();
    h.update(slate.signature.as_bytes());
    h.update([0u8]);
    h.update(slate.str.as_bytes());
    h.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// `domain:port`, lowercase, port 443 when absent, as the public relay compares them.
pub fn relay_name(domain: &str, port: Option<u64>) -> String {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{domain}:{}", port.unwrap_or(443))
}

/// A decoded Epicbox key: its base58 text (the queue name) and the public key.
#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    pub text: String,
    pub public_key: sig::PublicKey,
}

/// Parses `[epicbox://]<base58 key>[@domain[:port]]` by Epicmail's grammar. Any 2 version bytes
/// are accepted, as the stock relay accepts them; they stay part of the queue name, so mainnet and
/// floonet keys never share a queue.
pub fn decode_key(address: &str) -> Result<Key, String> {
    let parsed = parse_address(address).map_err(|_| "Wrong address format.".to_string())?;
    key_of(&parsed.public_key)
}

fn key_of(text: &str) -> Result<Key, String> {
    let public_key = sig::parse_public_key(text).map_err(|_| "Wrong address format.".to_string())?;
    Ok(Key { text: text.to_string(), public_key })
}

/// ECDSA over secp256k1 of SHA-256 of the UTF-8 text, DER hex, low-S only, with the hex decoded as
/// the stock relay decodes it (`epicmail_core::sig`).
pub fn signed_by(key: &Key, text: &str, signature_hex: &str) -> bool {
    sig::verify_with_key(&key.public_key, text, signature_hex).is_ok()
}

fn challenge_fresh(challenge: &str, now_ns: u64) -> bool {
    // `eicp-` from the websocket front-end, `ebh-` from Epicbox-over-HTTPS clients (the same spec as
    // the epic-relay /v1 API).
    let Some(rest) = challenge.strip_prefix(CHALLENGE_PREFIX).or_else(|| challenge.strip_prefix("ebh-")) else {
        return false;
    };
    if challenge.len() > 64 {
        return false;
    }
    let Some(secs) = rest.split('-').next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let now = now_ns / 1_000_000_000;
    secs <= now + 60 && now.saturating_sub(secs) <= CHALLENGE_WINDOW_S
}

pub(crate) fn id_text(id: u64) -> String {
    format!("icp{id}")
}

fn id_parse(text: &str) -> Option<u64> {
    text.strip_prefix("icp")?.parse().ok()
}

pub(crate) type Mem = VirtualMemory<DefaultMemoryImpl>;

/// The store, kept in stable memory (`layout.rs`, docs/STORAGE.md). The heap holds only a copy of
/// the meta record and the sweep cursors, so an upgrade copies nothing.
pub struct State {
    pub(crate) meta: MetaV1,
    meta_cell: StableCell<MetaRecord, Mem>,
    pub(crate) messages: StableBTreeMap<u64, MessageRecord, Mem>,
    pub(crate) forwards: StableBTreeMap<u64, ForwardRecord, Mem>,
    pub(crate) queue_index: StableBTreeMap<QueueKey, Stamp, Mem>,
    pub(crate) queue_sizes: StableBTreeMap<String, u64, Mem>,
    owners: StableBTreeMap<String, Principal, Mem>,
    pub(crate) seen: StableBTreeMap<String, (u64, u64), Mem>,
    http_rate: StableBTreeMap<String, (u64, u32), Mem>,
    changes: StableBTreeMap<u64, Stamp, Mem>,
    pub(crate) tombstones: StableBTreeMap<String, TombstoneRecord, Mem>,
    pub(crate) txlinks: StableBTreeMap<String, TxLinkRecord, Mem>,
    pub(crate) fe_log: StableBTreeMap<u64, ChangeRecord, Mem>,
    pub(crate) dedupe: StableBTreeMap<[u8; 32], u64, Mem>,
    pub(crate) sender_counts: StableBTreeMap<String, u64, Mem>,
    pub(crate) txid_index: StableBTreeMap<String, (), Mem>,
    pub(crate) pending_cancels: StableBTreeMap<String, (), Mem>,
    pub(crate) unanswered: StableBTreeMap<String, (), Mem>,
    pub(crate) used_challenges: StableBTreeMap<String, u64, Mem>,
    pub(crate) forward_dedupe: StableBTreeMap<[u8; 32], u64, Mem>,
    pub(crate) forward_peers: StableBTreeMap<String, (u64, u64), Mem>,
    pub(crate) forward_peer_counts: StableBTreeMap<String, u64, Mem>,
    pub(crate) expiries: StableBTreeMap<String, (), Mem>,
    /// Where the rolling sweeps of `seen` and `http_rate` go on; not kept across upgrades.
    seen_cursor: Option<String>,
    rate_cursor: Option<String>,
}

/// A fresh, empty store. In the canister use `State::open` on stable memory, once.
impl Default for State {
    fn default() -> Self {
        Self::open(DefaultMemoryImpl::default())
    }
}

pub(crate) fn live(posted_ns: u64, now_ns: u64) -> bool {
    now_ns.saturating_sub(posted_ns) < TTL_NS
}

/// The JSON frame a forward sends to the other relay, as Epicmail writes it.
fn forward_frame(slate: &PostSlate) -> String {
    serde_json::json!({
        "type": "PostSlate",
        "from": slate.from,
        "to": slate.to,
        "str": slate.str,
        "signature": slate.signature,
    })
    .to_string()
}

/// `from`, `to`, `str` and `signature` of a forward frame.
pub(crate) fn frame_fields(frame: &str) -> [String; 4] {
    let v: serde_json::Value = serde_json::from_str(frame).unwrap_or_default();
    ["from", "to", "str", "signature"].map(|k| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string())
}

/// What a delivery adds to a reply, beyond its `str`, `from` and `signature`.
pub(crate) const DELIVERY_OVERHEAD: usize = 64;

impl State {
    /// Opens the store in `memory`, or creates it when `memory` holds no store yet.
    pub fn open(memory: DefaultMemoryImpl) -> Self {
        let mm = MemoryManager::init(memory);
        let meta_cell = StableCell::init(mm.get(layout::META), MetaRecord::V1(MetaV1::default()));
        let MetaRecord::V1(meta) = meta_cell.get().clone();
        let mut s = Self {
            meta,
            meta_cell,
            messages: StableBTreeMap::init(mm.get(layout::MESSAGES)),
            forwards: StableBTreeMap::init(mm.get(layout::FORWARDS)),
            queue_index: StableBTreeMap::init(mm.get(layout::QUEUE_INDEX)),
            queue_sizes: StableBTreeMap::init(mm.get(layout::QUEUE_SIZES)),
            owners: StableBTreeMap::init(mm.get(layout::OWNERS)),
            seen: StableBTreeMap::init(mm.get(layout::SEEN)),
            http_rate: StableBTreeMap::init(mm.get(layout::HTTP_RATE)),
            changes: StableBTreeMap::init(mm.get(layout::CHANGES)),
            tombstones: StableBTreeMap::init(mm.get(layout::TOMBSTONES)),
            txlinks: StableBTreeMap::init(mm.get(layout::TXLINKS)),
            fe_log: StableBTreeMap::init(mm.get(layout::FE_LOG)),
            dedupe: StableBTreeMap::init(mm.get(layout::DEDUPE)),
            sender_counts: StableBTreeMap::init(mm.get(layout::SENDER_COUNTS)),
            txid_index: StableBTreeMap::init(mm.get(layout::TXID_INDEX)),
            pending_cancels: StableBTreeMap::init(mm.get(layout::PENDING_CANCELS)),
            unanswered: StableBTreeMap::init(mm.get(layout::UNANSWERED)),
            used_challenges: StableBTreeMap::init(mm.get(layout::USED_CHALLENGES)),
            forward_dedupe: StableBTreeMap::init(mm.get(layout::FORWARD_DEDUPE)),
            forward_peers: StableBTreeMap::init(mm.get(layout::FORWARD_PEERS)),
            forward_peer_counts: StableBTreeMap::init(mm.get(layout::FORWARD_PEER_COUNTS)),
            expiries: StableBTreeMap::init(mm.get(layout::EXPIRIES)),
            seen_cursor: None,
            rate_cursor: None,
        };
        if s.meta.indexes.is_none() {
            s.build_indexes();
        }
        s
    }

    /// Builds the store in `memory` from the state the heap version (up to ad7d370) saved. The
    /// caller has read that state out of `memory` first: the store's header overwrites it.
    pub fn from_legacy(legacy: LegacyState, memory: DefaultMemoryImpl) -> Self {
        let mut s = Self::open(memory);
        s.meta = MetaV1 {
            next_id: legacy.next_id,
            seq: 0,
            posters: legacy.posters,
            operators: legacy.operators.unwrap_or_default(),
            poster_added_by: legacy.poster_added_by.unwrap_or_default(),
            local_domains: legacy.local_domains,
            counters: legacy.counters,
            duplicates: legacy.counters_extra.map_or(0, |c| c.duplicates),
            bytes: 0,
            indexes: s.meta.indexes,
            ..MetaV1::default()
        };
        for (id, m) in legacy.messages {
            let expires_ns = m.posted_ns.saturating_add(TTL_NS);
            match m.relay {
                Some(peer) => {
                    let slate = PostSlate { from: m.from, to: m.to, str: m.str, signature: m.signature };
                    s.insert_forward(
                        id,
                        ForwardV1 {
                            peer,
                            kind: ForwardKind::PostSlate,
                            frame: forward_frame(&slate),
                            txid: None,
                            attempts: m.attempts,
                            next_at_ns: m.retry_after_ns,
                            created_ns: m.posted_ns,
                            expires_ns,
                            poster: m.poster,
                            last_error: None,
                        },
                    );
                }
                None => s.insert_message(
                    id,
                    MessageV1 {
                        queue: m.queue,
                        sender: m.sender,
                        from: m.from,
                        to: m.to,
                        str: m.str,
                        signature: m.signature,
                        posted_ns: m.posted_ns,
                        expires_ns,
                        poster: m.poster,
                        txid: None,
                        txidsig: None,
                        remote_endpoint: None,
                    },
                ),
            }
        }
        for (key, owner) in legacy.owners {
            s.owners.insert(key, owner);
        }
        for (digest, seen) in legacy.seen.unwrap_or_default() {
            s.seen.insert(digest, seen);
        }
        for (sender, rate) in legacy.http_rate.unwrap_or_default() {
            s.http_rate.insert(sender, rate);
        }
        s.save();
        s
    }

    pub(crate) fn save(&mut self) {
        self.meta_cell.set(MetaRecord::V1(self.meta.clone()));
    }

    pub(crate) fn queue_range(queue: &str) -> std::ops::RangeInclusive<QueueKey> {
        QueueKey { queue: queue.to_string(), id: 0 }..=QueueKey { queue: queue.to_string(), id: u64::MAX }
    }

    /// Puts a message in its queue and logs the change. Every writer stores a message through
    /// here, so the indexes and both change logs see it. The caller saves the meta record.
    pub(crate) fn insert_message(&mut self, id: u64, m: MessageV1) {
        self.index_message(id, &m);
        self.log_change(m.posted_ns, layout::LoggedChange::Put(crate::frontend::logged_put(id, &m)));
        let queue = m.queue.clone();
        self.queue_index
            .insert(QueueKey { queue: queue.clone(), id }, Stamp { at: m.posted_ns, text: m.sender.clone() });
        let size = self.queue_sizes.get(&queue).unwrap_or(0);
        self.queue_sizes.insert(queue.clone(), size + 1);
        self.meta.bytes += m.str.len() as u64;
        self.meta.seq += 1;
        self.changes.insert(self.meta.seq, Stamp { at: m.posted_ns, text: queue });
        self.messages.insert(id, MessageRecord::V1(m));
    }

    /// Queues a forward. Every writer queues one through here. The caller saves the meta record.
    pub(crate) fn insert_forward(&mut self, id: u64, f: ForwardV1) {
        self.meta.bytes += forward_bytes(&f) as u64;
        self.index_forward(id, &f);
        self.forwards.insert(id, ForwardRecord::V1(f));
    }

    /// Writes back a forward that is already queued, with a new schedule or attempt count.
    pub(crate) fn put_forward_row(&mut self, id: u64, f: ForwardV1) {
        self.forward_peers.insert(forward_peer_key(&f.peer, id), (f.next_at_ns, f.expires_ns));
        self.forwards.insert(id, ForwardRecord::V1(f));
    }

    pub(crate) fn message(&self, id: u64) -> Option<MessageV1> {
        self.messages.get(&id).map(|MessageRecord::V1(m)| m)
    }

    pub(crate) fn forward(&self, id: u64) -> Option<ForwardV1> {
        self.forwards.get(&id).map(|ForwardRecord::V1(f)| f)
    }

    /// Takes a message out of its queue and logs the removal. Every writer removes one through
    /// here. The caller saves the meta record.
    pub(crate) fn remove_message(&mut self, id: u64, now_ns: u64) -> Option<MessageV1> {
        let MessageRecord::V1(m) = self.messages.remove(&id)?;
        self.unindex_message(id, &m);
        self.log_change(now_ns, layout::LoggedChange::Removed { queue: m.queue.clone(), id });
        self.queue_index.remove(&QueueKey { queue: m.queue.clone(), id });
        match self.queue_sizes.get(&m.queue).unwrap_or(0) {
            0 | 1 => self.queue_sizes.remove(&m.queue),
            n => self.queue_sizes.insert(m.queue.clone(), n - 1),
        };
        self.meta.bytes = self.meta.bytes.saturating_sub(m.str.len() as u64);
        Some(m)
    }

    pub(crate) fn remove_forward(&mut self, id: u64) -> Option<ForwardV1> {
        let ForwardRecord::V1(f) = self.forwards.remove(&id)?;
        self.unindex_forward(id, &f);
        self.meta.bytes = self.meta.bytes.saturating_sub(forward_bytes(&f) as u64);
        Some(f)
    }

    /// Up to `limit` waiting messages of `queue`, oldest first, while their size fits `budget`.
    fn pending(&self, queue: &str, limit: u32, now_ns: u64, budget: &mut usize) -> Vec<Delivery> {
        let mut out = Vec::new();
        for e in self.queue_index.range(Self::queue_range(queue)) {
            if out.len() >= limit.min(MAX_PULL) as usize {
                break;
            }
            let id = e.key().id;
            if !live(e.value().at, now_ns) {
                continue;
            }
            let Some(m) = self.message(id) else { continue };
            let cost = m.str.len() + m.from.len() + m.signature.len() + DELIVERY_OVERHEAD;
            if cost > *budget {
                break;
            }
            *budget -= cost;
            out.push(Delivery {
                epicboxmsgid: id_text(id),
                from: m.from,
                str: m.str,
                signature: m.signature,
                posted_ns: m.posted_ns,
            });
        }
        out
    }

    /// Removes what has passed its retention, at most about `batch` entries of each kind: the
    /// oldest messages and forwards (ids grow with time), old change-log entries, and, as a
    /// rolling scan, stale dedupe digests and HTTPS rate windows. Run from a timer.
    pub fn sweep(&mut self, now_ns: u64, batch: usize) {
        for _ in 0..batch {
            match self.messages.first_key_value() {
                Some((id, MessageRecord::V1(m))) if !live(m.posted_ns, now_ns) => {
                    self.remove_message(id, now_ns);
                    self.meta.counters.expired += 1;
                }
                _ => break,
            }
        }
        for _ in 0..batch {
            match self.forwards.first_key_value() {
                Some((id, ForwardRecord::V1(f))) if now_ns >= f.expires_ns => {
                    self.remove_forward(id);
                    self.meta.counters.expired += 1;
                }
                _ => break,
            }
        }
        for _ in 0..batch {
            match self.changes.first_key_value() {
                Some((seq, stamp)) if !live(stamp.at, now_ns) => self.changes.remove(&seq),
                _ => break,
            };
        }
        let (stale, next) = rolling(&self.seen, &self.seen_cursor, batch, |(_, at)| !live(*at, now_ns));
        for k in stale {
            self.seen.remove(&k);
        }
        self.seen_cursor = next;
        let (stale, next) =
            rolling(&self.http_rate, &self.rate_cursor, batch, |(start, _)| now_ns.saturating_sub(*start) >= HOUR_NS);
        for k in stale {
            self.http_rate.remove(&k);
        }
        self.rate_cursor = next;
        self.sweep_frontend(now_ns, batch);
        self.save();
    }

    /// Every check a post must pass, without changing anything: `check_slate`, then for HTTPS the
    /// sender's hourly limit, then duplicates, the mailbox caps and the store cap. The ingress filter
    /// (`canister_inspect_message`) runs it to refuse junk before the canister pays for it, and
    /// `post` and `post_http` run it again in the update, so the two cannot drift. Anything past
    /// its retention counts as gone, though only the sweep removes it.
    pub fn check_post(&self, slate: &PostSlate, route: Route, now_ns: u64) -> Result<(CheckedSlate, Accepted), String> {
        let checked = check_slate(slate)?;
        if route == Route::Https && self.http_posts(&checked.sender.text, now_ns) >= crate::http::HTTP_POSTS_PER_HOUR {
            return Err("Too many posts from this sender; try again later.".into());
        }
        if let Some((id, at)) = self.seen.get(&post_digest(slate))
            && live(at, now_ns)
        {
            return Ok((checked, Accepted::Duplicate(id)));
        }
        let local = self.meta.local_domains.is_empty() || self.meta.local_domains.contains(&checked.relay);
        // Anyone may post over HTTPS, so forwarding for them would let anyone send mail to other
        // relays at this canister's cost. Posters (front-ends) still forward through `post`.
        if !local && route == Route::Https {
            return Err(format!("This relay keeps mail for its own domains only; post to {} instead.", checked.relay));
        }
        let (mut pending, mut from_sender) = (0i64, 0i64);
        for e in self.queue_index.range(Self::queue_range(&checked.queue)) {
            let Stamp { at, text: sender } = e.value();
            if live(at, now_ns) {
                pending += 1;
                from_sender += i64::from(sender == checked.sender.text);
            }
        }
        match tx::cap_gate(pending, from_sender, MAX_PENDING_PER_QUEUE as u32, MAX_PENDING_PER_SENDER_AND_QUEUE as u32) {
            Some(tx::CapRefusal::QueueFull) => return Err("Mailbox full.".into()),
            Some(tx::CapRefusal::SenderCapped) => return Err("Too many pending messages from this sender.".into()),
            None => {}
        }
        if self.held_full(now_ns) {
            return Err("Store full.".into());
        }
        if self.bytes_full(slate.str.len()) {
            return Err(refusal::STORE_FULL.into());
        }
        Ok((checked, Accepted::New { local }))
    }

    /// Whether the store holds `MAX_MESSAGES` messages and forwards that have not expired.
    pub(crate) fn held_full(&self, now_ns: u64) -> bool {
        let held = self.held();
        if held < MAX_MESSAGES as u64 {
            return false;
        }
        // Ids grow with time, so the expired ones are the first.
        let expired = self.messages.iter().take_while(|e| !live(MessageRecord::posted_ns(&e.value()), now_ns)).count()
            + self.forwards.iter().take_while(|e| now_ns >= ForwardRecord::expires_ns(&e.value())).count();
        held - expired as u64 >= MAX_MESSAGES as u64
    }

    /// Whether `len` more bytes would pass the byte cap.
    pub(crate) fn bytes_full(&self, len: usize) -> bool {
        self.meta.bytes.saturating_add(len as u64) > self.max_bytes()
    }

    pub fn max_bytes(&self) -> u64 {
        self.meta.max_bytes.unwrap_or(DEFAULT_MAX_BYTES)
    }

    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.meta.max_bytes = Some(max_bytes);
        self.save();
    }

    /// HTTPS posts taken from this sender key in its current hour.
    fn http_posts(&self, sender: &str, now_ns: u64) -> u32 {
        match self.http_rate.get(&sender.to_string()) {
            Some((start, count)) if now_ns.saturating_sub(start) < HOUR_NS => count,
            _ => 0,
        }
    }

    /// A post over HTTPS, where anyone may post and the canister pays: limited per sender key.
    /// Only posts that pass every check count against the limit, so nobody can use up another
    /// key's allowance with posts that key did not sign.
    pub fn post_http(&mut self, slate: PostSlate, now_ns: u64) -> Result<String, String> {
        let (checked, accepted) = match self.check_post(&slate, Route::Https, now_ns) {
            Ok(ok) => ok,
            Err(e) => {
                self.meta.counters.refused += 1;
                self.save();
                return Err(e);
            }
        };
        let sender = checked.sender.text.clone();
        let rate = match self.http_rate.get(&sender) {
            Some((start, count)) if now_ns.saturating_sub(start) < HOUR_NS => (start, count + 1),
            _ => (now_ns, 1),
        };
        self.http_rate.insert(sender, rate);
        Ok(self.take(slate, checked, accepted, Principal::anonymous(), now_ns))
    }

    pub fn post(&mut self, slate: PostSlate, poster: Principal, now_ns: u64) -> Result<String, String> {
        let (checked, accepted) = match self.check_post(&slate, Route::Poster, now_ns) {
            Ok(ok) => ok,
            Err(e) => {
                self.meta.counters.refused += 1;
                self.save();
                return Err(e);
            }
        };
        Ok(self.take(slate, checked, accepted, poster, now_ns))
    }

    /// Stores a post `check_post` accepted, and returns its id.
    fn take(
        &mut self,
        slate: PostSlate,
        checked: CheckedSlate,
        accepted: Accepted,
        poster: Principal,
        now_ns: u64,
    ) -> String {
        let local = match accepted {
            Accepted::Duplicate(id) => {
                self.meta.duplicates += 1;
                self.save();
                return id_text(id);
            }
            Accepted::New { local } => local,
        };
        let digest = post_digest(&slate);
        let CheckedSlate { sender, queue, relay } = checked;
        self.meta.next_id += 1;
        let id = self.meta.next_id;
        let expires_ns = now_ns.saturating_add(TTL_NS);
        if local {
            self.insert_message(
                id,
                MessageV1 {
                    queue,
                    sender: sender.text,
                    from: slate.from,
                    to: slate.to,
                    str: slate.str,
                    signature: slate.signature,
                    posted_ns: now_ns,
                    expires_ns,
                    poster,
                    txid: None,
                    txidsig: None,
                    remote_endpoint: None,
                },
            );
        } else {
            let f = ForwardV1 {
                peer: relay,
                kind: ForwardKind::PostSlate,
                frame: forward_frame(&slate),
                txid: None,
                attempts: 0,
                next_at_ns: 0,
                created_ns: now_ns,
                expires_ns,
                poster,
                last_error: None,
            };
            self.insert_forward(id, f);
        }
        self.seen.insert(digest, (id, now_ns));
        self.meta.counters.posted += 1;
        self.save();
        id_text(id)
    }

    fn signed_key(&self, auth: &SignedPull, now_ns: u64) -> Result<Key, String> {
        let key = decode_key(&auth.address)?;
        if !challenge_fresh(&auth.challenge, now_ns) {
            return Err("InvalidChallenge".into());
        }
        if !signed_by(&key, &auth.challenge, &auth.signature) {
            return Err("InvalidSignature".into());
        }
        Ok(key)
    }

    pub fn pull_signed(&self, auth: &SignedPull, now_ns: u64) -> Result<Option<Delivery>, String> {
        let key = self.signed_key(auth, now_ns)?;
        let mut budget = REPLY_BYTES;
        Ok(self.pending(&key.text, 1, now_ns, &mut budget).into_iter().next())
    }

    /// Waiting messages for a signed pull; `budget` is what is left of the reply's byte cap.
    pub fn pull_many_signed(
        &self,
        auth: &SignedPull,
        limit: u32,
        now_ns: u64,
        budget: &mut usize,
    ) -> Result<Vec<Delivery>, String> {
        let key = self.signed_key(auth, now_ns)?;
        Ok(self.pending(&key.text, limit, now_ns, budget))
    }

    pub fn made_signed(&mut self, made: &SignedMade, now_ns: u64) -> Result<(), String> {
        let key = check_made(made)?;
        let id = id_parse(&made.epicboxmsgid).ok_or("Unknown message id.")?;
        // Acknowledging something already gone is not an error: deliveries can repeat.
        if self.message(id).is_some_and(|m| m.queue == key.text) {
            self.remove_message(id, now_ns);
            self.meta.counters.made += 1;
            self.save();
        }
        Ok(())
    }

    pub fn claim(&mut self, address: &str, signature: &str, owner: Principal) -> Result<(), String> {
        let key = check_claim(address, signature, &owner)?;
        self.owners.insert(key.text, owner);
        Ok(())
    }

    pub fn owned_key(&self, address: &str, caller: Principal) -> Result<Key, String> {
        let key = decode_key(address)?;
        if self.owners.get(&key.text) != Some(caller) {
            return Err("Not the owner of this address.".into());
        }
        Ok(key)
    }

    pub fn pull_owned(&self, req: &OwnerPull, caller: Principal, now_ns: u64) -> Result<Vec<Delivery>, String> {
        let key = self.owned_key(&req.address, caller)?;
        let mut budget = REPLY_BYTES;
        Ok(self.pending(&key.text, req.limit, now_ns, &mut budget))
    }

    pub fn made_owned(
        &mut self,
        address: &str,
        ids: &[String],
        caller: Principal,
        now_ns: u64,
    ) -> Result<u32, String> {
        let key = self.owned_key(address, caller)?;
        let mut done = 0;
        for id in ids.iter().filter_map(|t| id_parse(t)) {
            if self.message(id).is_some_and(|m| m.queue == key.text) {
                self.remove_message(id, now_ns);
                self.meta.counters.made += 1;
                done += 1;
            }
        }
        self.save();
        Ok(done)
    }

    /// The queues that got a message after `cursor`, and the cursor to ask from next. Reads at
    /// most `MAX_CHANGES` log entries; while the returned cursor moves, there may be more. Every
    /// message still waiting was logged after cursor 0, as the log is kept for the retention.
    pub fn changes_since(&self, cursor: u64) -> (u64, Vec<String>) {
        let (mut last, mut queues, mut seen) = (None, Vec::new(), BTreeSet::new());
        for e in self.changes.range(cursor.saturating_add(1)..).take(MAX_CHANGES) {
            last = Some(*e.key());
            let queue = e.value().text;
            if seen.insert(queue.clone()) {
                queues.push(queue);
            }
        }
        (last.unwrap_or(self.meta.seq), queues)
    }

    /// Messages due for forwarding to another relay, oldest first.
    pub fn pull_outbound(&self, limit: u32, now_ns: u64) -> Vec<Outbound> {
        let mut out = Vec::new();
        let mut budget = REPLY_BYTES;
        for e in self.forwards.iter() {
            if out.len() >= limit.min(MAX_PULL) as usize {
                break;
            }
            let ForwardRecord::V1(f) = e.value();
            // CancelTx rows come from `fe_cancel`; their front-ends send them with `fe_forwards_due`.
            if f.kind != ForwardKind::PostSlate || f.next_at_ns > now_ns || now_ns >= f.expires_ns {
                continue;
            }
            let [from, to, str, signature] = frame_fields(&f.frame);
            let cost = f.frame.len() + DELIVERY_OVERHEAD;
            if cost > budget {
                break;
            }
            budget -= cost;
            out.push(Outbound { id: id_text(*e.key()), relay: f.peer, from, to, str, signature, attempts: f.attempts });
        }
        out
    }

    /// Records what a front-end forwarded. Returns (removed, dropped after too many attempts).
    pub fn outbound_done(&mut self, delivered: &[String], failed: &[ForwardFailure], now_ns: u64) -> (u32, u32) {
        let (mut removed, mut dropped) = (0, 0);
        for id in delivered.iter().filter_map(|t| id_parse(t)) {
            if self.remove_forward(id).is_some() {
                self.meta.counters.forwarded += 1;
                removed += 1;
            }
        }
        for f in failed {
            let Some(id) = id_parse(&f.id) else { continue };
            let Some(mut row) = self.forward(id) else { continue };
            row.attempts += 1;
            if row.attempts >= MAX_FORWARD_ATTEMPTS {
                self.remove_forward(id);
                self.meta.counters.forward_failed += 1;
                dropped += 1;
            } else {
                row.next_at_ns = now_ns + FORWARD_BACKOFF_NS * (1u64 << row.attempts.min(10));
                row.last_error = Some(f.error.chars().take(200).collect());
                self.put_forward_row(id, row);
            }
        }
        self.save();
        (removed, dropped)
    }

    pub fn is_poster(&self, who: &Principal) -> bool {
        self.meta.posters.contains(who)
    }

    pub fn posters(&self) -> &BTreeSet<Principal> {
        &self.meta.posters
    }

    pub fn operators(&self) -> &BTreeSet<Principal> {
        &self.meta.operators
    }

    pub fn poster_added_by(&self, poster: &Principal) -> Option<&Principal> {
        self.meta.poster_added_by.get(poster)
    }

    pub fn local_domains(&self) -> &BTreeSet<String> {
        &self.meta.local_domains
    }

    pub fn counters(&self) -> &Counters {
        &self.meta.counters
    }

    pub fn duplicates(&self) -> u64 {
        self.meta.duplicates
    }

    /// Messages and forwards held, expired ones included until the sweep removes them.
    pub fn held(&self) -> u64 {
        self.messages.len() + self.forwards.len()
    }

    pub fn queue_len(&self, queue: &str) -> u64 {
        self.queue_sizes.get(&queue.to_string()).unwrap_or(0)
    }

    pub fn owner_of(&self, key: &str) -> Option<Principal> {
        self.owners.get(&key.to_string())
    }

    /// Whether `who` may make an additive settings change: a controller or an operator.
    pub fn may_operate(&self, who: &Principal, is_controller: bool) -> bool {
        is_controller || self.meta.operators.contains(who)
    }

    /// Adds a poster. An operator (not a controller) is recorded as its adder, unless the poster
    /// was already on the list.
    pub fn add_poster(&mut self, poster: Principal, who: &Principal, is_controller: bool) {
        if self.meta.posters.insert(poster) && !is_controller {
            self.meta.poster_added_by.insert(poster, *who);
        }
        self.save();
    }

    /// Removes a poster: a controller any, an operator only one it added.
    pub fn remove_poster(&mut self, poster: &Principal, who: &Principal, is_controller: bool) -> Result<(), String> {
        let own = self.meta.poster_added_by.get(poster) == Some(who);
        if !(is_controller || (own && self.may_operate(who, false))) {
            return Err("controllers only, or the operator that added this poster".into());
        }
        self.meta.posters.remove(poster);
        self.meta.poster_added_by.remove(poster);
        self.save();
        Ok(())
    }

    pub fn set_operators(&mut self, operators: BTreeSet<Principal>) {
        self.meta.operators = operators;
        self.save();
    }

    /// Adds `domain` (as `host` or `host:port`) to the domains this store answers for.
    pub fn add_local_domain(&mut self, domain: &str) -> String {
        let name = local_domain_name(domain);
        self.meta.local_domains.insert(name.clone());
        self.save();
        name
    }

    /// Replaces the domains this store answers for.
    pub fn set_local_domains(&mut self, domains: &[String]) {
        self.meta.local_domains = domains.iter().map(|d| local_domain_name(d)).collect();
        self.save();
    }

    pub fn stats_view(&self) -> StatsView {
        StatsView {
            messages: self.held(),
            queues: self.queue_sizes.len(),
            bytes: self.meta.bytes,
            owners: self.owners.len(),
            posters: self.meta.posters.len() as u64,
            outbound: self.forwards.len(),
            local_domains: self.meta.local_domains.iter().cloned().collect(),
            counters: self.meta.counters.clone(),
        }
    }
}

impl MessageRecord {
    pub(crate) fn posted_ns(&self) -> u64 {
        let MessageRecord::V1(m) = self;
        m.posted_ns
    }
}

impl ForwardRecord {
    fn expires_ns(&self) -> u64 {
        let ForwardRecord::V1(f) = self;
        f.expires_ns
    }
}

/// The `str` bytes a forward counts against the byte cap: none for a CancelTx frame.
pub(crate) fn forward_bytes(f: &ForwardV1) -> usize {
    frame_fields(&f.frame)[2].len()
}

pub(crate) fn forward_peer_key(peer: &str, id: u64) -> String {
    format!("{peer} {id:020}")
}

fn local_domain_name(domain: &str) -> String {
    match domain.rsplit_once(':') {
        Some((host, port)) => relay_name(host, port.parse().ok()),
        None => relay_name(domain, None),
    }
}

/// Up to `batch` keys of `map` after `cursor` whose value is `stale`, and where the next scan
/// starts (`None`: from the beginning).
fn rolling<V: Storable>(
    map: &StableBTreeMap<String, V, Mem>,
    cursor: &Option<String>,
    batch: usize,
    stale: impl Fn(&V) -> bool,
) -> (Vec<String>, Option<String>) {
    use std::ops::Bound::{Excluded, Unbounded};
    let start = cursor.clone().map_or(Unbounded, Excluded);
    let (mut out, mut last, mut n) = (Vec::new(), None, 0);
    for e in map.range((start, Unbounded)) {
        if n >= batch {
            return (out, last);
        }
        n += 1;
        let key = e.key().clone();
        if stale(&e.value()) {
            out.push(key.clone());
        }
        last = Some(key);
    }
    (out, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::signature::Signer;
    use k256::ecdsa::{Signature, SigningKey};

    const MAINNET: [u8; 2] = [0x01, 0x00];
    const T0: u64 = 1_800_000_000 * 1_000_000_000;

    fn signing(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32].into()).unwrap()
    }

    fn address(key: &SigningKey) -> String {
        let point = key.verifying_key().to_sec1_point(true);
        let mut payload = MAINNET.to_vec();
        payload.extend_from_slice(point.as_bytes());
        let check = Sha256::digest(Sha256::digest(&payload));
        payload.extend_from_slice(&check[..4]);
        bs58::encode(payload).into_string()
    }

    fn sign(key: &SigningKey, text: &str) -> String {
        let sig: Signature = key.sign(text.as_bytes());
        let der = sig.normalize_s().to_der();
        der.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Each call gives a different message (the salt counts up), as real posts are.
    fn message(to: &str) -> String {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            r#"{{"destination":{{"public_key":"{to}","domain":"epicbox.example","port":443}},"encrypted_message":"00","salt":"{n:016x}","nonce":"000000000000000000000000"}}"#
        )
    }

    fn post(state: &mut State, from: &SigningKey, to: &str, now: u64) -> Result<String, String> {
        let str = message(to);
        let slate = PostSlate {
            from: format!("{}@epicbox.example", address(from)),
            to: format!("{to}@epicbox.example"),
            signature: sign(from, &str),
            str,
        };
        state.post(slate, Principal::anonymous(), now)
    }

    fn pull_auth(key: &SigningKey, now: u64) -> SignedPull {
        let challenge = format!("{CHALLENGE_PREFIX}{}-abcd", now / 1_000_000_000);
        SignedPull { address: address(key), signature: sign(key, &challenge), challenge }
    }

    #[test]
    fn post_pull_made_round_trip() {
        let (alice, bob) = (signing(1), signing(2));
        let mut s = State::default();
        let id = post(&mut s, &alice, &address(&bob), T0).unwrap();
        let got = s.pull_signed(&pull_auth(&bob, T0), T0).unwrap().unwrap();
        assert_eq!(got.epicboxmsgid, id);
        // Alice can't read Bob's queue, and a stale challenge is refused.
        assert_eq!(s.pull_signed(&pull_auth(&alice, T0), T0).unwrap(), None);
        assert!(s.pull_signed(&pull_auth(&bob, T0), T0 + 21 * 60 * 1_000_000_000).is_err());
        let made = SignedMade { address: address(&bob), signature: sign(&bob, &id), epicboxmsgid: id };
        s.made_signed(&made, T0).unwrap();
        assert_eq!(s.pull_signed(&pull_auth(&bob, T0), T0).unwrap(), None);
        assert_eq!(s.counters().made, 1);
    }

    #[test]
    fn forged_or_wrong_signatures_are_refused() {
        let (alice, bob, eve) = (signing(1), signing(2), signing(3));
        let mut s = State::default();
        let str = message(&address(&bob));
        let forged = PostSlate { from: address(&alice), to: address(&bob), signature: sign(&eve, &str), str };
        assert!(s.post(forged, Principal::anonymous(), T0).is_err());
        let id = post(&mut s, &alice, &address(&bob), T0).unwrap();
        let bad_made = SignedMade { address: address(&bob), signature: sign(&eve, &id), epicboxmsgid: id };
        assert!(s.made_signed(&bad_made, T0).is_err());
        assert_eq!(s.messages.len(), 1);
    }

    #[test]
    fn owner_claim_pulls_in_batches_and_messages_expire() {
        let (alice, maker) = (signing(1), signing(5));
        let owner = Principal::from_slice(&[7; 10]);
        let mut s = State::default();
        for i in 0..3 {
            post(&mut s, &alice, &address(&maker), T0 + i).unwrap();
        }
        assert!(s.pull_owned(&OwnerPull { address: address(&maker), limit: 10 }, owner, T0).is_err());
        let claim = format!("{CLAIM_PREFIX}{}", owner.to_text());
        s.claim(&address(&maker), &sign(&maker, &claim), owner).unwrap();
        let got = s.pull_owned(&OwnerPull { address: address(&maker), limit: 10 }, owner, T0).unwrap();
        assert_eq!(got.len(), 3);
        let ids: Vec<String> = got.iter().map(|d| d.epicboxmsgid.clone()).take(2).collect();
        assert_eq!(s.made_owned(&address(&maker), &ids, owner, T0).unwrap(), 2);
        // Expired, it is no longer offered; the sweep removes it.
        assert!(
            s.pull_owned(&OwnerPull { address: address(&maker), limit: 10 }, owner, T0 + TTL_NS + 2)
                .unwrap()
                .is_empty()
        );
        s.sweep(T0 + TTL_NS + 10, 100);
        assert!(s.messages.is_empty());
        assert_eq!(s.queue_len(&decode_key(&address(&maker)).unwrap().text), 0);
        assert_eq!(s.counters().expired, 1);
    }

    fn post_to(
        state: &mut State,
        from: &SigningKey,
        to: &str,
        domain: &str,
        port: u16,
        now: u64,
    ) -> Result<String, String> {
        let str = format!(
            r#"{{"destination":{{"public_key":"{to}","domain":"{domain}","port":{port}}},"encrypted_message":"00","salt":"0000000000000000","nonce":"000000000000000000000000"}}"#
        );
        let slate = PostSlate {
            from: format!("{}@icpepicbox.btlabs.uk", address(from)),
            to: format!("{to}@{domain}"),
            signature: sign(from, &str),
            str,
        };
        state.post(slate, Principal::anonymous(), now)
    }

    #[test]
    fn foreign_destinations_are_forwarded_not_kept() {
        let (maker, buyer) = (signing(5), signing(6));
        let mut s = State::default();
        s.add_local_domain("icpepicbox.btlabs.uk:443");
        let id = post_to(&mut s, &maker, &address(&buyer), "epicbox.epiccash.com", 443, T0).unwrap();
        // Not readable as a local queue.
        assert_eq!(s.pull_signed(&pull_auth(&buyer, T0), T0).unwrap(), None);
        let out = s.pull_outbound(10, T0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].relay, "epicbox.epiccash.com:443");
        assert!(out[0].to.ends_with("@epicbox.epiccash.com"));
        // A failure backs off, a success removes it.
        let fail = ForwardFailure { id: id.clone(), error: "refused".into() };
        assert_eq!(s.outbound_done(&[], &[fail], T0), (0, 0));
        assert!(s.pull_outbound(10, T0).is_empty());
        assert_eq!(s.pull_outbound(10, T0 + 31 * 1_000_000_000).len(), 1);
        assert_eq!(s.outbound_done(&[id], &[], T0), (1, 0));
        assert_eq!(s.counters().forwarded, 1);
        // A local destination stays here, and the domain compares case-insensitively.
        post_to(&mut s, &maker, &address(&buyer), "ICPepicbox.btlabs.uk", 443, T0).unwrap();
        assert!(s.pull_signed(&pull_auth(&buyer, T0), T0).unwrap().is_some());
    }

    #[test]
    fn a_relay_that_keeps_failing_is_given_up() {
        let (maker, buyer) = (signing(5), signing(6));
        let mut s = State::default();
        s.add_local_domain("icpepicbox.btlabs.uk:443");
        let id = post_to(&mut s, &maker, &address(&buyer), "gone.example", 443, T0).unwrap();
        let fail = ForwardFailure { id, error: "connect".into() };
        let mut dropped = 0;
        for _ in 0..MAX_FORWARD_ATTEMPTS {
            dropped += s.outbound_done(&[], std::slice::from_ref(&fail), T0).1;
        }
        assert_eq!(dropped, 1);
        assert_eq!(s.held(), 0);
        assert_eq!(s.counters().forward_failed, 1);
    }

    #[test]
    fn the_same_post_twice_is_one_message_even_after_it_was_taken() {
        let (alice, bob) = (signing(1), signing(2));
        let mut s = State::default();
        let str = message(&address(&bob));
        let slate = PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &str), str };
        let id = s.post(slate.clone(), Principal::anonymous(), T0).unwrap();
        assert_eq!(s.post(slate.clone(), Principal::anonymous(), T0 + 60).unwrap(), id);
        assert_eq!(s.messages.len(), 1);
        let made = SignedMade { address: address(&bob), signature: sign(&bob, &id), epicboxmsgid: id.clone() };
        s.made_signed(&made, T0).unwrap();
        // Replayed after Bob took it: still not a new message.
        assert_eq!(s.post(slate, Principal::anonymous(), T0 + 120).unwrap(), id);
        assert!(s.messages.is_empty());
        assert_eq!(s.duplicates(), 2);
    }

    #[test]
    fn operators_may_add_and_remove_posters_only() {
        // `add_poster`, `remove_poster` and `add_local_domain` share `may_operate`; the rest is controller-only.
        let (op, other) = (Principal::from_slice(&[1; 10]), Principal::from_slice(&[2; 10]));
        let mut s = State::default();
        assert!(!s.may_operate(&op, false));
        assert!(s.may_operate(&other, true), "a controller always may");
        s.set_operators([op].into_iter().collect());
        assert!(s.may_operate(&op, false));
        assert!(!s.may_operate(&other, false));
        assert_eq!(s.add_local_domain("Relay.Example.org"), "relay.example.org:443");
        assert_eq!(s.add_local_domain("relay.example.org:8443"), "relay.example.org:8443");
        assert_eq!(s.local_domains().len(), 2);
    }

    #[test]
    fn operators_remove_only_their_own_posters() {
        let (op, op2, ctl) =
            (Principal::from_slice(&[1; 10]), Principal::from_slice(&[2; 10]), Principal::from_slice(&[3; 10]));
        let (mine, theirs, old, by_ctl) = (
            Principal::from_slice(&[11; 10]),
            Principal::from_slice(&[12; 10]),
            Principal::from_slice(&[13; 10]),
            Principal::from_slice(&[14; 10]),
        );
        let mut s = State::default();
        s.set_operators([op, op2].into_iter().collect());
        s.meta.posters.insert(old); // no adder recorded, like every poster before this rule
        s.add_poster(mine, &op, false);
        s.add_poster(theirs, &op2, false);
        s.add_poster(by_ctl, &ctl, true);
        s.add_poster(old, &op, false); // already listed: no claim on it
        assert!(s.remove_poster(&theirs, &op, false).is_err());
        assert!(s.remove_poster(&old, &op, false).is_err());
        assert!(s.remove_poster(&by_ctl, &op, false).is_err());
        assert!(s.remove_poster(&mine, &Principal::from_slice(&[9; 10]), false).is_err());
        assert!(s.remove_poster(&mine, &op, false).is_ok());
        assert!(!s.is_poster(&mine));
        assert!(s.poster_added_by(&mine).is_none());
        // The controller removes any.
        assert!(s.remove_poster(&theirs, &ctl, true).is_ok());
        assert!(s.remove_poster(&old, &ctl, true).is_ok());
        assert!(s.remove_poster(&by_ctl, &ctl, true).is_ok());
        assert!(s.posters().is_empty());
        // An operator dropped from the list loses its rights over what it added.
        s.set_operators([op2].into_iter().collect());
        s.add_poster(mine, &op2, false);
        s.set_operators(BTreeSet::new());
        assert!(s.remove_poster(&mine, &op2, false).is_err());
    }

    /// The state the installed version (24d14dd) saved has no `poster_added_by`; it must load.
    #[test]
    fn loads_state_saved_by_the_previous_version() {
        #[derive(CandidType, Deserialize)]
        struct Previous {
            next_id: u64,
            messages: BTreeMap<u64, Stored>,
            queues: BTreeMap<String, BTreeSet<u64>>,
            posters: BTreeSet<Principal>,
            owners: BTreeMap<String, Principal>,
            counters: Counters,
            local_domains: BTreeSet<String>,
            outbound: BTreeSet<u64>,
            seen: Option<BTreeMap<String, (u64, u64)>>,
            counters_extra: Option<CountersExtra>,
            http_rate: Option<BTreeMap<String, (u64, u32)>>,
            operators: Option<BTreeSet<Principal>>,
        }
        let (poster, op) = (Principal::from_slice(&[5; 10]), Principal::from_slice(&[6; 10]));
        let old = Previous {
            next_id: 7,
            messages: BTreeMap::new(),
            queues: BTreeMap::new(),
            posters: [poster].into_iter().collect(),
            owners: BTreeMap::new(),
            counters: Counters::default(),
            local_domains: ["a.example:443".to_string()].into_iter().collect(),
            outbound: BTreeSet::new(),
            seen: None,
            counters_extra: None,
            http_rate: None,
            operators: Some([op].into_iter().collect()),
        };
        let bytes = candid::encode_one(&old).unwrap();
        let legacy: LegacyState = candid::decode_one(&bytes).unwrap();
        assert!(legacy.poster_added_by.is_none());
        let mut s = State::from_legacy(legacy, DefaultMemoryImpl::default());
        assert_eq!(s.meta.next_id, 7);
        assert!(s.is_poster(&poster));
        assert!(s.operators().contains(&op));
        assert!(s.poster_added_by(&poster).is_none());
        assert!(s.remove_poster(&poster, &op, false).is_err(), "pre-existing: controller only");
    }

    #[test]
    fn caps_hold() {
        let (alice, bob) = (signing(1), signing(2));
        let mut s = State::default();
        for _ in 0..MAX_PENDING_PER_SENDER_AND_QUEUE {
            post(&mut s, &alice, &address(&bob), T0).unwrap();
        }
        assert!(post(&mut s, &alice, &address(&bob), T0).is_err());
    }

    #[test]
    fn check_post_changes_nothing_and_agrees_with_post() {
        let (alice, bob, eve) = (signing(1), signing(2), signing(3));
        let mut s = State::default();
        let str = message(&address(&bob));
        let good = PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &str), str };
        let forged = PostSlate { signature: sign(&eve, &good.str), ..good.clone() };
        let big = PostSlate { str: "x".repeat(MAX_STR + 1), ..good.clone() };
        assert_eq!(check_slate(&forged).unwrap_err(), "Error postslate signature.");
        assert_eq!(check_slate(&big).unwrap_err(), "Slate is larger than 131072 bytes.");
        let checked = check_slate(&good).unwrap();
        assert_eq!(checked.queue, decode_key(&address(&bob)).unwrap().text);
        assert_eq!(checked.sender.text, decode_key(&address(&alice)).unwrap().text);
        let before = s.snapshot();
        assert_eq!(s.check_post(&good, Route::Poster, T0).unwrap().1, Accepted::New { local: true });
        assert!(s.check_post(&forged, Route::Https, T0).is_err());
        assert_eq!(s.snapshot(), before);
        let id = s.post(good.clone(), Principal::anonymous(), T0).unwrap();
        assert_eq!(s.check_post(&good, Route::Poster, T0).unwrap().1, Accepted::Duplicate(id_parse(&id).unwrap()));
        for _ in 1..MAX_PENDING_PER_SENDER_AND_QUEUE {
            post(&mut s, &alice, &address(&bob), T0).unwrap();
        }
        let next = message(&address(&bob));
        let next = PostSlate { signature: sign(&alice, &next), str: next, ..good.clone() };
        let refused = s.check_post(&next, Route::Poster, T0).unwrap_err();
        assert_eq!(s.post(next.clone(), Principal::anonymous(), T0).unwrap_err(), refused);
        // Expired messages no longer count, though only the sweep removes them.
        assert!(s.check_post(&next, Route::Poster, T0 + TTL_NS).is_ok());
    }

    #[test]
    fn posts_another_key_did_not_sign_do_not_use_up_its_https_allowance() {
        let (alice, bob, eve) = (signing(1), signing(2), signing(3));
        let mut s = State::default();
        let str = message(&address(&bob));
        let forged = PostSlate { from: address(&alice), to: address(&bob), signature: sign(&eve, &str), str };
        for _ in 0..crate::http::HTTP_POSTS_PER_HOUR + 5 {
            assert!(s.post_http(forged.clone(), T0).is_err());
        }
        let str = message(&address(&bob));
        let real = PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &str), str };
        s.post_http(real, T0).unwrap();
        assert_eq!(s.http_posts(&decode_key(&address(&alice)).unwrap().text, T0), 1);
    }

    /// A message epic-wallet's own code signed and encrypted (LEPIC conformance vector), so the
    /// k256 check here is proven against libsecp256k1's signatures, not only our own.
    #[test]
    fn accepts_a_stock_wallet_message() {
        let text = include_str!("../testdata/epicbox/message_v2_slate_floonet_custom_port.json");
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        let e = &v["expected"];
        let slate = PostSlate {
            from: e["from"].as_str().unwrap().into(),
            to: e["to"].as_str().unwrap().into(),
            str: e["str"].as_str().unwrap().into(),
            signature: e["signature"].as_str().unwrap().into(),
        };
        let mut s = State::default();
        let mut tampered = slate.clone();
        tampered.str = tampered.str.replacen("c2961bea", "c2961beb", 1);
        assert!(s.post(tampered, Principal::anonymous(), T0).is_err());
        s.post(slate.clone(), Principal::anonymous(), T0).unwrap();
        let queue = decode_key(&slate.to).unwrap().text;
        assert_eq!(s.queue_len(&queue), 1);
    }

    impl State {
        /// Everything a post could change, to show a check changed nothing.
        fn snapshot(&self) -> (MetaV1, u64, u64, u64, u64, u64) {
            let MetaRecord::V1(stored) = self.meta_cell.get().clone();
            assert_eq!(stored, self.meta, "the meta record in stable memory lags the heap copy");
            (
                self.meta.clone(),
                self.held(),
                self.queue_index.len(),
                self.seen.len(),
                self.http_rate.len(),
                self.changes.len(),
            )
        }
    }

    fn stored(queue: &str, sender: &str, posted_ns: u64, relay: Option<&str>) -> Stored {
        let str = format!("{{\"to\":\"{queue}\",\"n\":{posted_ns}}}");
        Stored {
            queue: queue.into(),
            sender: sender.into(),
            from: format!("{sender}@a.example"),
            to: format!("{queue}@b.example"),
            str,
            signature: "30".into(),
            posted_ns,
            poster: Principal::from_slice(&[4; 10]),
            relay: relay.map(Into::into),
            attempts: u32::from(relay.is_some()) * 3,
            retry_after_ns: posted_ns + 99,
        }
    }

    /// Every field the heap version kept comes across, and the result outlives a reopen.
    #[test]
    fn migrates_the_heap_state() {
        let (poster, op, added) =
            (Principal::from_slice(&[5; 10]), Principal::from_slice(&[6; 10]), Principal::from_slice(&[8; 10]));
        let owner = Principal::from_slice(&[7; 10]);
        let messages: BTreeMap<u64, Stored> = [
            (3, stored("q1", "s1", T0, None)),
            (4, stored("q1", "s2", T0 + 1, None)),
            (5, stored("q2", "s1", T0 + 2, None)),
            (6, stored("q9", "s1", T0 + 3, Some("far.example:443"))),
        ]
        .into_iter()
        .collect();
        let all: u64 = messages.values().map(|m| m.str.len() as u64).sum();
        let legacy = LegacyState {
            next_id: 6,
            queues: [("q1".to_string(), [3, 4].into()), ("q2".to_string(), [5].into())].into_iter().collect(),
            messages,
            posters: [poster, added].into_iter().collect(),
            owners: [("q1".to_string(), owner)].into_iter().collect(),
            counters: Counters { posted: 9, made: 2, expired: 1, refused: 4, forwarded: 1, forward_failed: 1 },
            local_domains: ["a.example:443".to_string()].into_iter().collect(),
            outbound: [6].into(),
            seen: Some([("ab".to_string(), (3, T0))].into_iter().collect()),
            counters_extra: Some(CountersExtra { duplicates: 5 }),
            http_rate: Some([("s1".to_string(), (T0, 2))].into_iter().collect()),
            operators: Some([op].into_iter().collect()),
            poster_added_by: Some([(added, op)].into_iter().collect()),
        };
        // Through Candid, as `post_upgrade` reads it.
        let legacy: LegacyState = candid::decode_one(&candid::encode_one(&legacy).unwrap()).unwrap();
        let memory = DefaultMemoryImpl::default();
        let s = State::from_legacy(legacy, memory.clone());
        drop(s);
        let s = State::open(memory);
        assert_eq!(s.meta.next_id, 6);
        assert_eq!(s.posters(), &[poster, added].into_iter().collect());
        assert_eq!(s.operators(), &[op].into_iter().collect());
        assert_eq!(s.poster_added_by(&added), Some(&op));
        assert_eq!(s.local_domains(), &["a.example:443".to_string()].into_iter().collect());
        assert_eq!(s.counters().posted, 9);
        assert_eq!(s.duplicates(), 5);
        assert_eq!(s.owner_of("q1"), Some(owner));
        assert_eq!(s.seen.get(&"ab".to_string()), Some((3, T0)));
        assert_eq!(s.http_posts("s1", T0), 2);
        assert_eq!((s.queue_len("q1"), s.queue_len("q2"), s.queue_len("q9")), (2, 1, 0));
        let mut budget = REPLY_BYTES;
        let q1 = s.pending("q1", 10, T0 + 10, &mut budget);
        assert_eq!(q1.iter().map(|d| d.epicboxmsgid.as_str()).collect::<Vec<_>>(), ["icp3", "icp4"]);
        assert_eq!(q1[0].from, "s1@a.example");
        let m = s.message(4).unwrap();
        assert_eq!((m.sender.as_str(), m.posted_ns, m.expires_ns), ("s2", T0 + 1, T0 + 1 + TTL_NS));
        // The forward keeps its id, attempts and retry time, and its fields come back unchanged.
        assert!(s.pull_outbound(10, T0 + 3 + 98).is_empty());
        let out = s.pull_outbound(10, T0 + 3 + 99);
        let old = stored("q9", "s1", T0 + 3, Some("far.example:443"));
        assert_eq!(
            out,
            [Outbound {
                id: "icp6".into(),
                relay: "far.example:443".into(),
                from: old.from,
                to: old.to,
                str: old.str,
                signature: old.signature,
                attempts: 3,
            }]
        );
        let v = s.stats_view();
        assert_eq!((v.messages, v.queues, v.outbound, v.owners, v.posters), (4, 2, 1, 1, 2));
        assert_eq!(v.bytes, all);
        // Each local message is in the change log; new ids carry on after the old ones.
        assert_eq!(s.changes_since(0), (3, vec!["q1".to_string(), "q2".to_string()]));
    }

    #[test]
    fn changes_since_names_each_queue_that_got_mail() {
        let (alice, bob, carol) = (signing(1), signing(2), signing(3));
        let mut s = State::default();
        assert_eq!(s.changes_since(0), (0, vec![]));
        post(&mut s, &alice, &address(&bob), T0).unwrap();
        post(&mut s, &alice, &address(&bob), T0).unwrap();
        post(&mut s, &bob, &address(&carol), T0).unwrap();
        let (bq, cq) = (decode_key(&address(&bob)).unwrap().text, decode_key(&address(&carol)).unwrap().text);
        assert_eq!(s.changes_since(0), (3, vec![bq.clone(), cq.clone()]));
        assert_eq!(s.changes_since(2), (3, vec![cq]));
        assert_eq!(s.changes_since(3), (3, vec![]));
        // A forward goes in no local queue, so it is not a change here.
        s.add_local_domain("epicbox.example:443");
        post_to(&mut s, &alice, &address(&bob), "far.example", 443, T0).unwrap();
        assert_eq!(s.changes_since(3), (3, vec![]));
        // Acknowledging does not rewind the feed.
        let id = s.pull_signed(&pull_auth(&bob, T0), T0).unwrap().unwrap().epicboxmsgid;
        s.made_signed(&SignedMade { address: address(&bob), signature: sign(&bob, &id), epicboxmsgid: id }, T0)
            .unwrap();
        assert_eq!(s.changes_since(3), (3, vec![]));
        // One answer reads at most MAX_CHANGES entries.
        for i in 0..(MAX_CHANGES as u64 + 5) {
            s.meta.seq += 1;
            s.changes.insert(s.meta.seq, Stamp { at: T0, text: format!("q{}", i % 2) });
        }
        let (next, queues) = s.changes_since(3);
        assert_eq!((next, queues.len()), (3 + MAX_CHANGES as u64, 2));
        assert_eq!(s.changes_since(next).0, s.meta.seq);
    }

    #[test]
    fn the_sweep_removes_what_is_past_retention_in_batches() {
        let (alice, bob) = (signing(1), signing(2));
        let mut s = State::default();
        s.add_local_domain("epicbox.example:443");
        for i in 0..5 {
            post(&mut s, &alice, &address(&bob), T0 + i).unwrap();
        }
        post_to(&mut s, &alice, &address(&bob), "far.example", 443, T0).unwrap();
        let str = message(&address(&bob));
        s.post_http(PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &str), str }, T0)
            .unwrap();
        let later = message(&address(&bob));
        let fresh = T0 + TTL_NS - 1;
        s.post(
            PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &later), str: later },
            Principal::anonymous(),
            fresh,
        )
        .unwrap();
        assert_eq!((s.held(), s.seen.len(), s.http_rate.len(), s.changes.len()), (8, 8, 1, 7));
        let end = T0 + TTL_NS + 10;
        s.sweep(end, 2);
        assert_eq!(s.messages.len(), 7 - 2);
        s.sweep(end, 100);
        // The message posted late stays; everything else is gone.
        assert_eq!((s.messages.len(), s.forwards.len()), (1, 0));
        assert_eq!(s.queue_len(&decode_key(&address(&bob)).unwrap().text), 1);
        assert_eq!(s.counters().expired, 7);
        assert_eq!((s.seen.len(), s.http_rate.len(), s.changes.len()), (1, 0, 1));
        assert_eq!(s.meta.bytes, s.message(s.meta.next_id).unwrap().str.len() as u64);
        assert_eq!(s.snapshot().0, s.meta);
    }

    #[test]
    fn pull_replies_stay_under_the_byte_cap() {
        let (alice, bob) = (signing(1), signing(2));
        let mut s = State::default();
        for i in 0..MAX_PENDING_PER_SENDER_AND_QUEUE as u8 {
            let pad = "a".repeat(MAX_STR - 300);
            let str = format!(
                r#"{{"destination":{{"public_key":"{}","domain":"epicbox.example","port":443}},"encrypted_message":"{pad}","salt":"{i:02x}","nonce":"00"}}"#,
                address(&bob)
            );
            s.post(
                PostSlate { from: address(&alice), to: address(&bob), signature: sign(&alice, &str), str },
                Principal::anonymous(),
                T0,
            )
            .unwrap();
        }
        let mut budget = REPLY_BYTES;
        let got = s.pull_many_signed(&pull_auth(&bob, T0), 50, T0, &mut budget).unwrap();
        let bytes: usize = got.iter().map(|d| d.str.len() + d.from.len() + d.signature.len()).sum();
        assert!(got.len() < 20 && got.len() >= 11, "{}", got.len());
        assert!(bytes <= REPLY_BYTES);
        // A second mailbox in the same reply gets what is left: here nothing.
        assert!(s.pull_many_signed(&pull_auth(&bob, T0), 50, T0, &mut budget).unwrap().is_empty());
        s.claim(
            &address(&bob),
            &sign(&bob, &format!("{CLAIM_PREFIX}{}", Principal::anonymous().to_text())),
            Principal::anonymous(),
        )
        .unwrap();
        assert_eq!(
            s.pull_owned(&OwnerPull { address: address(&bob), limit: 50 }, Principal::anonymous(), T0).unwrap().len(),
            got.len()
        );
    }

    /// LEPIC's address vectors: every valid one decodes, every key-level invalid one is refused.
    #[test]
    fn address_vectors() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/epicbox");
        let mut checked = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.starts_with("address_") {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let Some(input) = v["inputs"]["text"].as_str().or(v["inputs"]["address"].as_str()) else { continue };
            let key_level = [
                "_checksum.",
                "_hex_key.",
                "_long_key.",
                "_short_key.",
                "_non_base58_character.",
                "_invalid_empty.",
                "_leading_space.",
            ];
            if name.starts_with("address_invalid_") {
                if key_level.iter().any(|k| name.contains(k)) {
                    assert!(decode_key(input).is_err(), "{name} should fail");
                    checked += 1;
                }
            } else {
                assert!(decode_key(input).is_ok(), "{name} should decode");
                checked += 1;
            }
        }
        assert!(checked >= 10, "only {checked} vectors checked");
    }
}
