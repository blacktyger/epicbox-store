//! The front-end API (`fe_*`): what Epicmail's `IcpStore` calls to use this canister as its store.
//! The contract is Epicmail's docs/icp-frontend.did; the rules follow Epicmail's SQLite store,
//! with the protocol checks from `epicmail-core`.
//!
//! Every writer goes through `State::insert_message`, `remove_message`, `insert_forward` and
//! `remove_forward`, which keep the indexes below and the front-end change log (`fe_log`). No
//! write here scans a whole map; the indexes give each one its rows directly. Pruning runs in
//! the existing sweep (`sweep_frontend`), from the first key of each ordered index, so an idle
//! store pays a handful of lookups per sweep.

use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Deserialize, Principal};
use epicmail_core::address::parse_address;
use epicmail_core::post::{PostReq, check_envelope};
use epicmail_core::{ids, refusal, sig, text, tx};
use sha2::{Digest, Sha256};

use crate::layout::{
    ChangeRecord, ChangeV1, ForwardKind, ForwardV1, LoggedChange, LoggedPut, MessageV1, QueueKey, TombstoneRecord,
    TombstoneV1, TxLinkRecord, TxLinkV1,
};
use crate::store::{
    CheckedSlate, MAX_PENDING_PER_QUEUE, MAX_PENDING_PER_SENDER_AND_QUEUE, MAX_STR, PostSlate, REPLY_BYTES, State,
    TTL_NS, check_slate_tx, forward_bytes, forward_peer_key, live,
};

/// The front-end API version `version` reports. A breaking change to the fe_* contract bumps it.
pub const API_VERSION: u32 = 1;
/// The epicmail-core version this build uses (crates/epicmail-core/Cargo.toml; a test checks it).
pub const CORE_VERSION: &str = "0.1.0";
/// Entries kept in the change log at most. Older ones go as new ones come; a cursor before
/// the first kept entry gets `Gap`.
pub const FE_LOG_MAX: u64 = 200_000;
/// Items in one page or one batch.
pub const MAX_PAGE: usize = 1000;
pub const MAX_FORWARDS_DUE: usize = 500;
pub const MAX_PENDING_CANCELS: usize = 64;
/// Message bodies one query reads at most, so a page stays far below the query instruction limit.
const READ_BUDGET: usize = 32 << 20;
const MAX_TX_KEYS: usize = 8;
const MAX_PEER: usize = 260;
const MAX_KEY: usize = 128;
const MAX_CHALLENGE_KEY: usize = 512;
const MAX_ERROR: usize = 200;
/// What one `MsgMeta` or `ForwardRow` adds to a reply beyond its texts.
const ROW_OVERHEAD: usize = 64;

pub type MsgMeta = LoggedPut;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct FeMessage {
    pub id: u64,
    pub queue: String,
    pub from: String,
    pub str: String,
    pub signature: String,
    pub txid: Option<String>,
    pub posted_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct FePut {
    pub from: String,
    pub to: String,
    pub str: String,
    pub signature: String,
    pub txid: Option<String>,
    pub txidsig: Option<String>,
    pub remote_endpoint: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum FePutResult {
    Stored(u64),
    Duplicate(u64),
    QueueFull,
    SenderCapped,
    Cancelled,
    NotParticipant,
    Refused(String),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct FeForward {
    pub peer: String,
    pub kind: ForwardKind,
    pub frame: String,
    pub txid: Option<String>,
    pub tx_keys: Vec<String>,
    pub expires_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct ForwardRow {
    pub id: u64,
    pub peer: String,
    pub kind: ForwardKind,
    pub frame: String,
    pub attempts: u32,
    pub created_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum ForwardOutcome {
    Done,
    Failed { next_ns: u64, error: String, drop: bool },
    Deferred { next_ns: u64, error: String },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct ForwardResult {
    pub id: u64,
    pub outcome: ForwardOutcome,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum Change {
    Put(MsgMeta),
    Removed { queue: String, ids: Vec<u64> },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub msgs: Vec<MsgMeta>,
    pub seq: u64,
    pub done: bool,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct ChangesPage {
    pub seq: u64,
    pub changes: Vec<Change>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum FeChanges {
    Ok(ChangesPage),
    Gap,
    Err(String),
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct QueueIds {
    pub queue: String,
    pub ids: Vec<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Tombstone {
    pub participants: Vec<String>,
    pub receiver: Option<String>,
    pub acknowledged: bool,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct TxInfo {
    pub participants: Vec<String>,
    pub endpoints: Vec<String>,
    pub tombstone: Option<Tombstone>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct FeCancel {
    pub txid: String,
    pub participants: Vec<String>,
    pub receiver: Option<String>,
    pub forwards: Vec<FeForward>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct CancelWrite {
    pub queues: Vec<String>,
    pub forwards_queued: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct FeStats {
    pub messages_waiting: u64,
    pub mailboxes_waiting: u64,
    pub oldest_waiting_ns: Option<u64>,
    pub forwards_waiting: u64,
    pub forward_peers: u64,
    pub oldest_forward_ns: Option<u64>,
    pub tombstones: u64,
    pub bytes: u64,
    pub max_bytes: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Version {
    pub canister: String,
    pub core: String,
    pub api_version: u32,
}

pub fn version() -> Version {
    Version { canister: env!("CARGO_PKG_VERSION").into(), core: CORE_VERSION.into(), api_version: API_VERSION }
}

/// What the change log keeps of a message.
pub(crate) fn logged_put(id: u64, m: &MessageV1) -> LoggedPut {
    LoggedPut {
        id,
        queue: m.queue.clone(),
        sender_key: m.sender.clone(),
        txid: m.txid.clone(),
        bytes: m.str.len() as u32,
        posted_ns: m.posted_ns,
        expires_ns: m.expires_ns,
    }
}

// Index keys. Fixed-width numbers keep each index in time or id order.

/// SHA-256 over each part, each prefixed by its length as u64 little-endian: Epicmail's
/// `dedupe_message` and `dedupe_forward`.
fn digest(parts: &[&str]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().into()
}

fn message_digest(queue: &str, sender: &str, body: &str, signature: &str) -> [u8; 32] {
    digest(&[queue, sender, body, signature])
}

fn forward_digest(peer: &str, frame: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((peer.len() as u64).to_le_bytes());
    h.update(peer.as_bytes());
    h.update(frame.as_bytes());
    h.finalize().into()
}

fn sender_key(queue: &str, sender: &str) -> String {
    format!("{queue} {sender}")
}

fn txid_key(txid: &str, queue: &str, id: u64) -> String {
    format!("{txid} {queue} {id:020}")
}

fn pending_key(receiver: &str, created_ns: u64, txid: &str) -> String {
    format!("{receiver} {created_ns:020} {txid}")
}

fn unanswered_key(at_ns: u64, txid: &str) -> String {
    format!("{at_ns:020} {txid}")
}

const EXPIRY_TOMBSTONE: char = 't';
const EXPIRY_TXLINK: char = 'l';
const EXPIRY_CHALLENGE: char = 'c';

fn expiry_key(kind: char, expires_ns: u64, key: &str) -> String {
    format!("{kind}{expires_ns:020} {key}")
}

/// The keys of `prefix`: `prefix` itself, then everything up to `prefix~`. Every key text in these
/// indexes is base58, hex, digits or `domain:port`, all below `~`.
fn prefix_range(prefix: String) -> std::ops::Range<String> {
    let end = format!("{prefix}~");
    prefix..end
}

fn last_field(key: &str) -> &str {
    key.rsplit_once(' ').map_or(key, |(_, t)| t)
}

/// A peer: `domain:port`, short, no whitespace or control characters.
fn check_peer(peer: &str) -> Result<(), String> {
    let ok = !peer.is_empty()
        && peer.len() <= MAX_PEER
        && peer.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
        && peer.chars().all(|c| c.is_ascii_graphic() && c != '~');
    if ok { Ok(()) } else { Err(format!("Invalid peer: {}", peer.chars().take(64).collect::<String>())) }
}

fn check_key_text(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_KEY || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("Invalid participant key.".into());
    }
    Ok(())
}

/// The core checks for a frame the front-end queues: its type matches `kind`, and it is a post
/// or a cancellation the relay would take. Returns the txid the frame carries.
fn check_frame(kind: ForwardKind, frame: &str) -> Result<Option<String>, String> {
    let v: serde_json::Value = serde_json::from_str(frame).map_err(|_| "The frame is not JSON.".to_string())?;
    let field = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let want = match kind {
        ForwardKind::PostSlate => "PostSlate",
        ForwardKind::CancelTx => "CancelTx",
    };
    if field("type").as_deref() != Some(want) {
        return Err(format!("The frame is not a {want}."));
    }
    match kind {
        ForwardKind::PostSlate => {
            let envelope = check_envelope(PostReq::from_json(&v), MAX_STR, true).map_err(|r| r.text())?;
            Ok(envelope.txid)
        }
        ForwardKind::CancelTx => {
            let key = field("address")
                .and_then(|a| parse_address(&a).ok())
                .ok_or_else(|| refusal::CANCEL_NO_ADDRESS.to_string())?
                .public_key;
            let txid = field("epicboxtxid")
                .filter(|t| ids::is_txid(t))
                .ok_or_else(|| refusal::CANCEL_BAD_TXID.to_string())?;
            let signature = field("signature").ok_or_else(|| refusal::CANCEL_NO_SIGNATURE.to_string())?;
            if sig::verify(&key, &text::cancel_text(&txid), &signature).is_err()
                && sig::verify(&key, &txid, &signature).is_err()
            {
                return Err(refusal::CANCEL_BAD_SIGNATURE.into());
            }
            Ok(Some(txid))
        }
    }
}

impl State {
    pub fn is_frontend(&self, p: &Principal) -> bool {
        self.meta.frontends.as_ref().is_some_and(|f| f.contains(p))
    }

    pub fn frontends(&self) -> Vec<Principal> {
        self.meta.frontends.iter().flatten().copied().collect()
    }

    pub fn set_frontends(&mut self, frontends: &[Principal]) {
        self.meta.frontends = Some(frontends.iter().copied().collect());
        self.save();
    }

    // The hooks every writer goes through (store.rs calls them).

    pub(crate) fn index_message(&mut self, id: u64, m: &MessageV1) {
        self.dedupe.insert(message_digest(&m.queue, &m.sender, &m.str, &m.signature), id);
        let k = sender_key(&m.queue, &m.sender);
        let n = self.sender_counts.get(&k).unwrap_or(0);
        self.sender_counts.insert(k, n + 1);
        if let Some(t) = &m.txid {
            self.txid_index.insert(txid_key(t, &m.queue, id), ());
        }
    }

    pub(crate) fn unindex_message(&mut self, id: u64, m: &MessageV1) {
        let d = message_digest(&m.queue, &m.sender, &m.str, &m.signature);
        if self.dedupe.get(&d) == Some(id) {
            self.dedupe.remove(&d);
        }
        let k = sender_key(&m.queue, &m.sender);
        match self.sender_counts.get(&k).unwrap_or(0) {
            0 | 1 => self.sender_counts.remove(&k),
            n => self.sender_counts.insert(k, n - 1),
        };
        if let Some(t) = &m.txid {
            self.txid_index.remove(&txid_key(t, &m.queue, id));
        }
    }

    pub(crate) fn index_forward(&mut self, id: u64, f: &ForwardV1) {
        self.forward_dedupe.insert(forward_digest(&f.peer, &f.frame), id);
        self.forward_peers.insert(forward_peer_key(&f.peer, id), (f.next_at_ns, f.expires_ns));
        let n = self.forward_peer_counts.get(&f.peer).unwrap_or(0);
        self.forward_peer_counts.insert(f.peer.clone(), n + 1);
    }

    pub(crate) fn unindex_forward(&mut self, id: u64, f: &ForwardV1) {
        let d = forward_digest(&f.peer, &f.frame);
        if self.forward_dedupe.get(&d) == Some(id) {
            self.forward_dedupe.remove(&d);
        }
        self.forward_peers.remove(&forward_peer_key(&f.peer, id));
        match self.forward_peer_counts.get(&f.peer).unwrap_or(0) {
            0 | 1 => self.forward_peer_counts.remove(&f.peer),
            n => self.forward_peer_counts.insert(f.peer.clone(), n - 1),
        };
    }

    /// Appends to the front-end change log, dropping the oldest entry past `FE_LOG_MAX`.
    pub(crate) fn log_change(&mut self, at_ns: u64, change: LoggedChange) {
        let seq = self.meta.fe_seq.unwrap_or(0) + 1;
        self.meta.fe_seq = Some(seq);
        self.fe_log.insert(seq, ChangeRecord::V1(ChangeV1 { at_ns, change }));
        if self.fe_log.len() > FE_LOG_MAX
            && let Some(first) = self.fe_log.keys().next()
        {
            self.fe_log.remove(&first);
        }
    }

    /// Builds the indexes from the messages and forwards already held: once, on the first open
    /// of a store that has none (an upgrade from 0.1). The change log starts empty; the front-end
    /// takes a snapshot first.
    pub(crate) fn build_indexes(&mut self) {
        let messages: Vec<(u64, MessageV1)> =
            self.messages.iter().map(|e| (*e.key(), self.message(*e.key()).expect("listed"))).collect();
        for (id, m) in &messages {
            self.index_message(*id, m);
        }
        drop(messages);
        let forwards: Vec<(u64, ForwardV1)> =
            self.forwards.iter().map(|e| (*e.key(), self.forward(*e.key()).expect("listed"))).collect();
        for (id, f) in &forwards {
            self.index_forward(*id, f);
        }
        self.meta.indexes = Some(1);
        self.save();
    }

    /// The front-end's part of the sweep: change-log entries past retention, and tombstones,
    /// transaction links and used proofs past their expiry. Each step looks at the first key of
    /// an ordered index and stops at the first that is not due.
    pub(crate) fn sweep_frontend(&mut self, now_ns: u64, batch: usize) {
        for _ in 0..batch {
            match self.fe_log.first_key_value() {
                Some((seq, ChangeRecord::V1(c))) if !live(c.at_ns, now_ns) => self.fe_log.remove(&seq),
                _ => break,
            };
        }
        let mut left = batch;
        for kind in [EXPIRY_CHALLENGE, EXPIRY_TXLINK, EXPIRY_TOMBSTONE] {
            while left > 0 {
                let Some(k) = self.expiries.keys_range(kind.to_string()..).next() else { break };
                let Some((expires, key)) = k.strip_prefix(kind).and_then(|r| r.split_once(' ')) else { break };
                if expires.parse::<u64>().map_or(true, |e| e > now_ns) {
                    break;
                }
                let key = key.to_string();
                self.expiries.remove(&k);
                match kind {
                    EXPIRY_CHALLENGE => {
                        self.used_challenges.remove(&key);
                    }
                    EXPIRY_TXLINK => self.drop_txlink(&key),
                    _ => self.drop_tombstone(&key),
                }
                left -= 1;
            }
        }
    }

    fn txlink(&self, txid: &str) -> Option<TxLinkV1> {
        self.txlinks.get(&txid.to_string()).map(|TxLinkRecord::V1(l)| l)
    }

    fn tombstone(&self, txid: &str) -> Option<TombstoneV1> {
        self.tombstones.get(&txid.to_string()).map(|TombstoneRecord::V1(t)| t)
    }

    fn drop_txlink(&mut self, txid: &str) {
        if let Some(TxLinkRecord::V1(l)) = self.txlinks.remove(&txid.to_string())
            && let Some((_, at)) = &l.origin
            && l.answered_ns.is_none()
        {
            self.unanswered.remove(&unanswered_key(*at, txid));
        }
    }

    fn drop_tombstone(&mut self, txid: &str) {
        if let Some(TombstoneRecord::V1(t)) = self.tombstones.remove(&txid.to_string())
            && let Some(r) = &t.receiver
        {
            self.pending_cancels.remove(&pending_key(r, t.created_ns, txid));
        }
    }

    /// Epicmail's `link_tx` and `round_trip` in one write: adds the keys and the endpoint, and
    /// when a slate was stored, records who started the transaction or that the other party
    /// answered. Each link keeps the record for another retention.
    fn touch_tx(
        &mut self,
        txid: &str,
        keys: &[String],
        endpoint: Option<&str>,
        slate: Option<(&str, bool)>,
        now_ns: u64,
    ) {
        let old = self.txlink(txid);
        let mut l = old.clone().unwrap_or(TxLinkV1 { created_ns: now_ns, ..TxLinkV1::default() });
        l.participants.extend(keys.iter().cloned());
        l.endpoints.extend(endpoint.map(str::to_string));
        if let Some((sender, first)) = slate {
            match &l.origin {
                None if first => {
                    l.origin = Some((sender.to_string(), now_ns));
                    if self.tombstone(txid).is_none() {
                        self.unanswered.insert(unanswered_key(now_ns, txid), ());
                    }
                }
                Some((origin, at)) if origin != sender && l.answered_ns.is_none() => {
                    l.answered_ns = Some(now_ns);
                    self.unanswered.remove(&unanswered_key(*at, txid));
                }
                _ => {}
            }
        }
        if let Some(o) = &old {
            self.expiries.remove(&expiry_key(EXPIRY_TXLINK, o.expires_ns, txid));
        }
        l.expires_ns = now_ns.saturating_add(TTL_NS);
        self.expiries.insert(expiry_key(EXPIRY_TXLINK, l.expires_ns, txid), ());
        self.txlinks.insert(txid.to_string(), TxLinkRecord::V1(l));
    }

    fn refused(&mut self, r: FePutResult) -> Result<FePutResult, String> {
        self.meta.counters.refused += 1;
        self.save();
        Ok(r)
    }

    /// Stores a slate the front-end took for one of its mailboxes. The order is Epicmail's
    /// `put_message`: the core post checks, the tombstone and participants, dedupe, the mailbox
    /// caps, then the store caps.
    pub fn fe_put(&mut self, p: FePut, poster: Principal, now_ns: u64) -> Result<FePutResult, String> {
        if let Some(ep) = &p.remote_endpoint {
            check_peer(ep)?;
        }
        let slate = PostSlate { from: p.from, to: p.to, str: p.str, signature: p.signature };
        let (checked, tx_fields) = match check_slate_tx(&slate, Some((p.txid, p.txidsig))) {
            Ok(ok) => ok,
            Err(e) => return self.refused(FePutResult::Refused(e)),
        };
        let CheckedSlate { sender, queue, .. } = checked;
        let sender = sender.text;
        let (txid, txidsig) = tx_fields.unzip();
        let mut first_of_tx = false;
        if let Some(t) = &txid {
            let participants: Vec<String> =
                self.txlink(t).map(|l| l.participants.into_iter().collect()).unwrap_or_default();
            match tx::tx_gate(self.tombstones.contains_key(t), &participants, &sender) {
                tx::TxGate::Cancelled => return self.refused(FePutResult::Cancelled),
                tx::TxGate::NotParticipant => return self.refused(FePutResult::NotParticipant),
                tx::TxGate::Proceed { first_of_tx: f } => first_of_tx = f,
            }
        }
        if let Some(id) = self.dedupe.get(&message_digest(&queue, &sender, &slate.str, &slate.signature))
            && self.queue_index.get(&QueueKey { queue: queue.clone(), id }).is_some_and(|s| live(s.at, now_ns))
        {
            self.meta.duplicates += 1;
            self.save();
            return Ok(FePutResult::Duplicate(id));
        }
        let mut in_queue = self.queue_len(&queue) as i64;
        let mut from_sender = self.sender_counts.get(&sender_key(&queue, &sender)).unwrap_or(0) as i64;
        let caps = (MAX_PENDING_PER_QUEUE as u32, MAX_PENDING_PER_SENDER_AND_QUEUE as u32);
        if tx::cap_gate(in_queue, from_sender, caps.0, caps.1).is_some() {
            // At a cap: count again without what expired and is not swept yet.
            (in_queue, from_sender) = (0, 0);
            for e in self.queue_index.range(Self::queue_range(&queue)) {
                let s = e.value();
                if live(s.at, now_ns) {
                    in_queue += 1;
                    from_sender += i64::from(s.text == sender);
                }
            }
        }
        match tx::cap_gate(in_queue, from_sender, caps.0, caps.1) {
            Some(tx::CapRefusal::QueueFull) => return self.refused(FePutResult::QueueFull),
            Some(tx::CapRefusal::SenderCapped) => return self.refused(FePutResult::SenderCapped),
            None => {}
        }
        if self.held_full(now_ns) || self.bytes_full(slate.str.len()) {
            return self.refused(FePutResult::Refused(refusal::STORE_FULL.into()));
        }
        self.meta.next_id += 1;
        let id = self.meta.next_id;
        let endpoint = p.remote_endpoint.clone();
        self.insert_message(
            id,
            MessageV1 {
                queue: queue.clone(),
                sender: sender.clone(),
                from: slate.from,
                to: slate.to,
                str: slate.str,
                signature: slate.signature,
                posted_ns: now_ns,
                expires_ns: now_ns.saturating_add(TTL_NS),
                poster,
                txid: txid.clone(),
                txidsig,
                remote_endpoint: p.remote_endpoint,
            },
        );
        if let Some(t) = &txid {
            self.touch_tx(t, &[sender.clone(), queue], endpoint.as_deref(), Some((&sender, first_of_tx)), now_ns);
        }
        self.meta.counters.posted += 1;
        self.save();
        Ok(FePutResult::Stored(id))
    }

    /// Checks a forward and builds its row, without storing it.
    fn forward_row(&self, f: &FeForward, poster: Principal, now_ns: u64) -> Result<ForwardV1, String> {
        check_peer(&f.peer)?;
        let frame_txid = check_frame(f.kind, &f.frame)?;
        if f.txid.is_some() && f.txid != frame_txid {
            return Err("txid does not match the frame.".into());
        }
        if f.tx_keys.len() > MAX_TX_KEYS {
            return Err(format!("At most {MAX_TX_KEYS} tx_keys."));
        }
        for k in &f.tx_keys {
            check_key_text(k)?;
        }
        Ok(ForwardV1 {
            peer: f.peer.clone(),
            kind: f.kind,
            frame: f.frame.clone(),
            txid: f.txid.clone(),
            attempts: 0,
            next_at_ns: 0,
            created_ns: now_ns,
            expires_ns: f.expires_ns.min(now_ns.saturating_add(TTL_NS)),
            poster,
            last_error: None,
        })
    }

    /// Queues a frame for a peer. False: the same frame is already queued for that peer.
    pub fn fe_put_forward(&mut self, f: FeForward, poster: Principal, now_ns: u64) -> Result<bool, String> {
        let row = self.forward_row(&f, poster, now_ns)?;
        if let Some(id) = self.forward_dedupe.get(&forward_digest(&row.peer, &row.frame))
            && self.forwards.contains_key(&id)
        {
            return Ok(false);
        }
        if self.held_full(now_ns) || self.bytes_full(forward_bytes(&row)) {
            return Err(refusal::STORE_FULL.into());
        }
        self.meta.next_id += 1;
        let id = self.meta.next_id;
        self.insert_forward(id, row);
        if let Some(t) = &f.txid {
            self.touch_tx(t, &f.tx_keys, Some(&f.peer), None, now_ns);
        }
        self.save();
        Ok(true)
    }

    /// Waiting messages without bodies, by id after `after`, for the front-end's mirror.
    pub fn fe_snapshot(&self, after: Option<u64>, limit: u32, now_ns: u64) -> Snapshot {
        let limit = (limit as usize).clamp(1, MAX_PAGE);
        let start = after.map_or(0, |a| a.saturating_add(1));
        let (mut msgs, mut reply, mut read, mut done) = (Vec::new(), 0usize, 0usize, true);
        if after != Some(u64::MAX) {
            for e in self.messages.range(start..) {
                let crate::layout::MessageRecord::V1(m) = e.value();
                let row = ROW_OVERHEAD + m.queue.len() + m.sender.len() + m.txid.as_ref().map_or(0, String::len);
                if msgs.len() >= limit || reply + row > REPLY_BYTES || read + m.str.len() > READ_BUDGET {
                    done = false;
                    break;
                }
                read += m.str.len();
                if live(m.posted_ns, now_ns) {
                    reply += row;
                    msgs.push(logged_put(*e.key(), &m));
                }
            }
        }
        Snapshot { msgs, seq: self.meta.fe_seq.unwrap_or(0), done }
    }

    /// Changes after `seq`. Consecutive removals from one queue come as one `Removed`.
    pub fn fe_changes(&self, seq: u64) -> FeChanges {
        let current = self.meta.fe_seq.unwrap_or(0);
        if seq > current {
            return FeChanges::Err(format!("seq {seq} is ahead of the log ({current})."));
        }
        if seq == current {
            return FeChanges::Ok(ChangesPage { seq, changes: Vec::new() });
        }
        if self.fe_log.keys().next().is_none_or(|first| first > seq + 1) {
            return FeChanges::Gap;
        }
        let (mut changes, mut last, mut reply, mut entries) = (Vec::<Change>::new(), seq, 0usize, 0usize);
        for e in self.fe_log.range(seq + 1..) {
            let ChangeRecord::V1(c) = e.value();
            let size = match &c.change {
                LoggedChange::Put(p) => ROW_OVERHEAD + p.queue.len() + p.sender_key.len() + 40,
                LoggedChange::Removed { queue, .. } => 8 + queue.len(),
            };
            if entries >= MAX_PAGE || reply + size > REPLY_BYTES {
                break;
            }
            entries += 1;
            reply += size;
            last = *e.key();
            match (c.change, changes.last_mut()) {
                (LoggedChange::Removed { queue, id }, Some(Change::Removed { queue: q, ids })) if *q == queue => {
                    ids.push(id)
                }
                (LoggedChange::Removed { queue, id }, _) => changes.push(Change::Removed { queue, ids: vec![id] }),
                (LoggedChange::Put(p), _) => changes.push(Change::Put(p)),
            }
        }
        FeChanges::Ok(ChangesPage { seq: last, changes })
    }

    /// The waiting messages among `ids`, in the order asked, while they fit one reply.
    pub fn fe_fetch(&self, ids: &[u64], now_ns: u64) -> Result<Vec<FeMessage>, String> {
        if ids.len() > MAX_PAGE {
            return Err(format!("At most {MAX_PAGE} ids."));
        }
        let mut out = Vec::new();
        let mut reply = 0usize;
        for &id in ids {
            let Some(m) = self.message(id) else { continue };
            if !live(m.posted_ns, now_ns) {
                continue;
            }
            let size = ROW_OVERHEAD + m.queue.len() + m.from.len() + m.str.len() + m.signature.len() + 40;
            if reply + size > REPLY_BYTES {
                break;
            }
            reply += size;
            out.push(FeMessage {
                id,
                queue: m.queue,
                from: m.from,
                str: m.str,
                signature: m.signature,
                txid: m.txid,
                posted_ns: m.posted_ns,
            });
        }
        Ok(out)
    }

    /// Removes each id that sits in its queue, and the other waiting messages of its txid in that
    /// queue (Epicmail's `made_one`). Returns how many messages went, siblings included.
    pub fn fe_ack(&mut self, acks: &[QueueIds], now_ns: u64) -> Result<u64, String> {
        if acks.iter().map(|a| a.ids.len()).sum::<usize>() > MAX_PAGE {
            return Err(format!("At most {MAX_PAGE} ids."));
        }
        let mut removed = 0u64;
        for QueueIds { queue, ids } in acks {
            for &id in ids {
                if !self.queue_index.contains_key(&QueueKey { queue: queue.clone(), id }) {
                    continue;
                }
                let Some(m) = self.remove_message(id, now_ns) else { continue };
                removed += 1;
                if let Some(t) = &m.txid {
                    let siblings: Vec<u64> = self
                        .txid_index
                        .keys_range(prefix_range(format!("{t} {queue} ")))
                        .filter_map(|k| last_field(&k).parse().ok())
                        .collect();
                    for s in siblings {
                        removed += u64::from(self.remove_message(s, now_ns).is_some());
                    }
                }
            }
        }
        self.meta.counters.made += removed;
        self.save();
        Ok(removed)
    }

    /// Peers with a forward due, the longest waiting first.
    pub fn fe_forward_peers_due(&self, now_ns: u64) -> Vec<String> {
        let mut due: BTreeMap<String, u64> = BTreeMap::new();
        for e in self.forward_peers.iter() {
            let (next_at, expires) = e.value();
            if next_at > now_ns || now_ns >= expires {
                continue;
            }
            let Some((peer, _)) = e.key().rsplit_once(' ') else { continue };
            let at = due.entry(peer.to_string()).or_insert(next_at);
            *at = (*at).min(next_at);
        }
        let mut peers: Vec<(u64, String)> = due.into_iter().map(|(p, at)| (at, p)).collect();
        peers.sort();
        peers.into_iter().take(MAX_PAGE).map(|(_, p)| p).collect()
    }

    /// The due forwards of `peer`, oldest first, while they fit one reply.
    pub fn fe_forwards_due(&self, peer: &str, limit: u32, now_ns: u64) -> Vec<ForwardRow> {
        let limit = (limit as usize).clamp(1, MAX_FORWARDS_DUE);
        let mut out = Vec::new();
        let mut reply = 0usize;
        for e in self.forward_peers.range(prefix_range(format!("{peer} "))) {
            let (next_at, expires) = e.value();
            if next_at > now_ns || now_ns >= expires {
                continue;
            }
            let Some(id) = last_field(e.key()).parse::<u64>().ok() else { continue };
            let Some(f) = self.forward(id) else { continue };
            let size = ROW_OVERHEAD + f.peer.len() + f.frame.len();
            if out.len() >= limit || reply + size > REPLY_BYTES {
                break;
            }
            reply += size;
            out.push(ForwardRow {
                id,
                peer: f.peer,
                kind: f.kind,
                frame: f.frame,
                attempts: f.attempts,
                created_ns: f.created_ns,
            });
        }
        out
    }

    /// Records what happened to forwards the front-end sent.
    pub fn fe_forward_results(&mut self, results: &[ForwardResult]) -> Result<(), String> {
        if results.len() > MAX_PAGE {
            return Err(format!("At most {MAX_PAGE} results."));
        }
        for ForwardResult { id, outcome } in results {
            let Some(mut f) = self.forward(*id) else { continue };
            match outcome {
                ForwardOutcome::Done => {
                    self.remove_forward(*id);
                    self.meta.counters.forwarded += 1;
                }
                ForwardOutcome::Failed { drop: true, .. } => {
                    self.remove_forward(*id);
                    self.meta.counters.forward_failed += 1;
                }
                ForwardOutcome::Failed { next_ns, error, .. } => {
                    f.attempts = f.attempts.saturating_add(1);
                    f.next_at_ns = *next_ns;
                    f.last_error = Some(error.chars().take(MAX_ERROR).collect());
                    self.put_forward_row(*id, f);
                }
                ForwardOutcome::Deferred { next_ns, error } => {
                    f.next_at_ns = *next_ns;
                    f.last_error = Some(error.chars().take(MAX_ERROR).collect());
                    self.put_forward_row(*id, f);
                }
            }
        }
        self.save();
        Ok(())
    }

    /// Who takes part in `txid`: the linked keys and the queues and senders of its waiting
    /// messages, the remote mailboxes, and its tombstone.
    pub fn fe_tx_info(&self, txid: &str) -> TxInfo {
        let link = self.txlink(txid).unwrap_or_default();
        let mut participants: Vec<String> = link.participants.into_iter().collect();
        for k in self.txid_index.keys_range(prefix_range(format!("{txid} "))) {
            let mut parts = k.split(' ');
            let (Some(_), Some(queue), Some(id)) = (parts.next(), parts.next(), parts.next()) else { continue };
            let Ok(id) = id.parse::<u64>() else { continue };
            tx::add_participant(&mut participants, queue.to_string());
            if let Some(stamp) = self.queue_index.get(&QueueKey { queue: queue.to_string(), id }) {
                tx::add_participant(&mut participants, stamp.text);
            }
        }
        TxInfo {
            participants,
            endpoints: link.endpoints.into_iter().collect(),
            tombstone: self.tombstone(txid).map(|t| Tombstone {
                participants: t.participants,
                receiver: t.receiver,
                acknowledged: t.acknowledged,
            }),
        }
    }

    /// Cancels a transaction the front-end checked with core's `cancel_gate`: writes the tombstone
    /// once, removes every waiting message of the txid, and queues a CancelTx once per peer, ever.
    /// Caps do not apply to cancellations.
    pub fn fe_cancel(&mut self, c: &FeCancel, poster: Principal, now_ns: u64) -> Result<CancelWrite, String> {
        if !ids::is_txid(&c.txid) {
            return Err(refusal::CANCEL_BAD_TXID.into());
        }
        if c.participants.is_empty() || c.participants.len() > MAX_TX_KEYS {
            return Err(format!("Between 1 and {MAX_TX_KEYS} participants."));
        }
        for k in c.participants.iter().chain(&c.receiver) {
            check_key_text(k)?;
        }
        if c.forwards.len() > MAX_TX_KEYS {
            return Err(format!("At most {MAX_TX_KEYS} forwards."));
        }
        let rows = c
            .forwards
            .iter()
            .map(|f| {
                if f.kind != ForwardKind::CancelTx {
                    return Err("A cancel forward must be a CancelTx.".to_string());
                }
                // A cancellation forward is not part of the transaction it cancels.
                let mut row = self.forward_row(&FeForward { txid: None, tx_keys: Vec::new(), ..f.clone() }, poster, now_ns)?;
                row.txid = None;
                Ok(row)
            })
            .collect::<Result<Vec<_>, String>>()?;

        let txid = c.txid.as_str();
        let mut tomb = match self.tombstone(txid) {
            Some(t) => t,
            None => {
                if let Some(r) = &c.receiver {
                    self.pending_cancels.insert(pending_key(r, now_ns, txid), ());
                }
                self.expiries.insert(expiry_key(EXPIRY_TOMBSTONE, now_ns.saturating_add(TTL_NS), txid), ());
                TombstoneV1 {
                    participants: c.participants.clone(),
                    receiver: c.receiver.clone(),
                    acknowledged: c.receiver.is_none(),
                    created_ns: now_ns,
                    cancel_peers: BTreeSet::new(),
                }
            }
        };
        let waiting: Vec<(String, u64)> = self
            .txid_index
            .keys_range(prefix_range(format!("{txid} ")))
            .filter_map(|k| {
                let mut parts = k.split(' ').skip(1);
                Some((parts.next()?.to_string(), parts.next()?.parse().ok()?))
            })
            .collect();
        let mut queues = BTreeSet::new();
        for (queue, id) in waiting {
            if self.remove_message(id, now_ns).is_some() {
                queues.insert(queue);
            }
        }
        if let Some(l) = self.txlink(txid)
            && let Some((_, at)) = l.origin
            && l.answered_ns.is_none()
        {
            self.unanswered.remove(&unanswered_key(at, txid));
        }
        let mut forwards_queued = 0u32;
        for row in rows {
            if !tomb.cancel_peers.insert(row.peer.clone()) {
                continue;
            }
            if let Some(id) = self.forward_dedupe.get(&forward_digest(&row.peer, &row.frame))
                && self.forwards.contains_key(&id)
            {
                continue;
            }
            self.meta.next_id += 1;
            let id = self.meta.next_id;
            self.insert_forward(id, row);
            forwards_queued += 1;
        }
        self.tombstones.insert(txid.to_string(), TombstoneRecord::V1(tomb));
        self.save();
        Ok(CancelWrite { queues: queues.into_iter().collect(), forwards_queued })
    }

    /// Tombstones for `receiver` it has not acknowledged, oldest first.
    pub fn fe_pending_cancels(&self, receiver: &str) -> Vec<String> {
        self.pending_cancels
            .keys_range(prefix_range(format!("{receiver} ")))
            .take(MAX_PENDING_CANCELS)
            .map(|k| last_field(&k).to_string())
            .collect()
    }

    pub fn fe_ack_cancel(&mut self, receiver: &str, txid: &str) {
        let Some(mut t) = self.tombstone(txid) else { return };
        if t.acknowledged || t.receiver.as_deref() != Some(receiver) {
            return;
        }
        t.acknowledged = true;
        self.pending_cancels.remove(&pending_key(receiver, t.created_ns, txid));
        self.tombstones.insert(txid.to_string(), TombstoneRecord::V1(t));
    }

    /// Single use of a `/v1` proof: true the first time, false after. Kept until `expires_ns`,
    /// at most one retention.
    pub fn fe_use_challenge(&mut self, key: &str, expires_ns: u64, now_ns: u64) -> Result<bool, String> {
        if key.is_empty() || key.len() > MAX_CHALLENGE_KEY {
            return Err(format!("The key must be 1 to {MAX_CHALLENGE_KEY} bytes."));
        }
        if self.used_challenges.contains_key(&key.to_string()) {
            return Ok(false);
        }
        let expires = expires_ns.clamp(now_ns, now_ns.saturating_add(TTL_NS));
        self.used_challenges.insert(key.to_string(), expires);
        self.expiries.insert(expiry_key(EXPIRY_CHALLENGE, expires, key), ());
        Ok(true)
    }

    pub fn fe_stats(&self, now_ns: u64) -> FeStats {
        let first_live = self.messages.iter().map(|e| e.value()).find(|crate::layout::MessageRecord::V1(m)| {
            live(m.posted_ns, now_ns)
        });
        let expired_messages = self
            .messages
            .iter()
            .take_while(|e| !live(crate::layout::MessageRecord::posted_ns(&e.value()), now_ns))
            .count() as u64;
        let first_forward = self
            .forwards
            .iter()
            .map(|e| e.value())
            .find(|crate::layout::ForwardRecord::V1(f)| now_ns < f.expires_ns);
        FeStats {
            messages_waiting: self.messages.len() - expired_messages,
            mailboxes_waiting: self.queue_sizes.len(),
            oldest_waiting_ns: first_live.map(|crate::layout::MessageRecord::V1(m)| m.posted_ns),
            forwards_waiting: self.forwards.len(),
            forward_peers: self.forward_peer_counts.len(),
            oldest_forward_ns: first_forward.map(|crate::layout::ForwardRecord::V1(f)| f.created_ns),
            tombstones: self.tombstones.len(),
            bytes: self.meta.bytes,
            max_bytes: self.max_bytes(),
        }
    }

    /// Transactions started at or before `before_ns` that the other party never answered and
    /// nobody cancelled.
    pub fn fe_unanswered(&self, before_ns: u64) -> u64 {
        self.unanswered.keys_range(..format!("{before_ns:020}~")).count() as u64
    }
}
