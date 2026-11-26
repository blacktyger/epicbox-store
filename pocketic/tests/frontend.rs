//! The front-end API in PocketIC: one test per new method, an upgrade from the stable-memory
//! version (9d9f796), cycles per call, and the cycles an idle canister burns in an hour.
//!
//! Needs the PocketIC server (`POCKET_IC_BIN`) and the modules: `EPICBOX_NEW_WASM` (`./build.sh`),
//! `EPICBOX_STABLE_WASM` (9d9f796) for the upgrade, and for the idle comparison
//! `EPICBOX_IDLE_WASMS`, a comma-separated list of `name=path` (the new module is always measured).

use std::time::Duration;

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use k256::ecdsa::signature::Signer;
use k256::ecdsa::{Signature, SigningKey};
use pocket_ic::{PocketIc, PocketIcBuilder};
use sha2::{Digest, Sha256};

// The old interface, as the upgrade test declares it.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct PostSlate {
    from: String,
    to: String,
    str: String,
    signature: String,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct SignedPull {
    address: String,
    challenge: String,
    signature: String,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct OwnerPull {
    address: String,
    limit: u32,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Delivery {
    epicboxmsgid: String,
    from: String,
    str: String,
    signature: String,
    posted_ns: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Counters {
    posted: u64,
    made: u64,
    expired: u64,
    refused: u64,
    forwarded: u64,
    forward_failed: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Outbound {
    id: String,
    relay: String,
    from: String,
    to: String,
    str: String,
    signature: String,
    attempts: u32,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct StatsView {
    messages: u64,
    queues: u64,
    bytes: u64,
    owners: u64,
    posters: u64,
    outbound: u64,
    local_domains: Vec<String>,
    counters: Counters,
}

// The front-end interface, as docs/icp-frontend.did in Epicmail declares it.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq)]
enum ForwardKind {
    PostSlate,
    CancelTx,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct MsgMeta {
    id: u64,
    queue: String,
    sender_key: String,
    txid: Option<String>,
    bytes: u32,
    posted_ns: u64,
    expires_ns: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct FeMessage {
    id: u64,
    queue: String,
    from: String,
    str: String,
    signature: String,
    txid: Option<String>,
    posted_ns: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FePut {
    from: String,
    to: String,
    str: String,
    signature: String,
    txid: Option<String>,
    txidsig: Option<String>,
    remote_endpoint: Option<String>,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
enum FePutResult {
    Stored(u64),
    Duplicate(u64),
    QueueFull,
    SenderCapped,
    Cancelled,
    NotParticipant,
    Refused(String),
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FeForward {
    peer: String,
    kind: ForwardKind,
    frame: String,
    txid: Option<String>,
    tx_keys: Vec<String>,
    expires_ns: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct ForwardRow {
    id: u64,
    peer: String,
    kind: ForwardKind,
    frame: String,
    attempts: u32,
    created_ns: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
enum ForwardOutcome {
    Done,
    Failed { next_ns: u64, error: String, drop: bool },
    Deferred { next_ns: u64, error: String },
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct ForwardResult {
    id: u64,
    outcome: ForwardOutcome,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct QueueIds {
    queue: String,
    ids: Vec<u64>,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
enum Change {
    Put(MsgMeta),
    Removed(QueueIds),
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct ChangesPage {
    seq: u64,
    changes: Vec<Change>,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
enum FeChanges {
    Ok(ChangesPage),
    Gap,
    Err(String),
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Snapshot {
    msgs: Vec<MsgMeta>,
    seq: u64,
    done: bool,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Tombstone {
    participants: Vec<String>,
    receiver: Option<String>,
    acknowledged: bool,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct TxInfo {
    participants: Vec<String>,
    endpoints: Vec<String>,
    tombstone: Option<Tombstone>,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct FeCancel {
    txid: String,
    participants: Vec<String>,
    receiver: Option<String>,
    forwards: Vec<FeForward>,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct CancelWrite {
    queues: Vec<String>,
    forwards_queued: u32,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct FeStats {
    messages_waiting: u64,
    mailboxes_waiting: u64,
    oldest_waiting_ns: Option<u64>,
    forwards_waiting: u64,
    forward_peers: u64,
    oldest_forward_ns: Option<u64>,
    tombstones: u64,
    bytes: u64,
    max_bytes: u64,
}
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
struct Version {
    canister: String,
    core: String,
    api_version: u32,
}

const LOCAL: &str = "a.example";
const PEER: &str = "b.example:443";
const TX: &str = "abcdefghijklmnopqrstuvwxyz012345";
const TTL_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;

fn signing(n: u32) -> SigningKey {
    let mut seed = [7u8; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    SigningKey::from_bytes(&seed.into()).unwrap()
}

fn address(key: &SigningKey) -> String {
    let point = key.verifying_key().to_sec1_point(true);
    let mut payload = vec![0x01, 0x00];
    payload.extend_from_slice(point.as_bytes());
    let check = Sha256::digest(Sha256::digest(&payload));
    payload.extend_from_slice(&check[..4]);
    bs58::encode(payload).into_string()
}

fn sign(key: &SigningKey, text: &str) -> String {
    let sig: Signature = key.sign(text.as_bytes());
    sig.normalize_s().to_der().as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// A slate body of about `size` bytes, different for every `n`.
fn body(to: &SigningKey, domain: &str, n: u64, size: usize) -> String {
    let enc = "ab".repeat(size.saturating_sub(250) / 2);
    format!(
        r#"{{"destination":{{"public_key":"{}","domain":"{domain}","port":443}},"encrypted_message":"{enc}","salt":"{n:016x}","nonce":"000000000000000000000000"}}"#,
        address(to)
    )
}

fn slate(from: &SigningKey, to: &SigningKey, domain: &str, n: u64) -> PostSlate {
    let str = body(to, domain, n, 2000);
    PostSlate {
        from: format!("{}@{domain}", address(from)),
        to: format!("{}@{domain}", address(to)),
        signature: sign(from, &str),
        str,
    }
}

fn put(from: &SigningKey, to: &SigningKey, n: u64, txid: Option<&str>) -> FePut {
    let str = body(to, LOCAL, n, 3072);
    FePut {
        from: address(from),
        to: address(to),
        signature: sign(from, &str),
        str,
        txid: txid.map(str::to_string),
        txidsig: txid.map(|t| sign(from, t)),
        remote_endpoint: None,
    }
}

fn principal(n: u8) -> Principal {
    Principal::from_slice(&[n; 29])
}

fn wasm(var: &str) -> Vec<u8> {
    let path = std::env::var(var).unwrap_or_else(|_| panic!("set {var}"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

struct Store {
    pic: PocketIc,
    id: Principal,
    controller: Principal,
    front: Principal,
}

impl Store {
    fn install(wasm: Vec<u8>) -> Store {
        let pic = PocketIcBuilder::new().with_application_subnet().build();
        let controller = principal(1);
        let id = pic.create_canister_with_settings(Some(controller), None);
        pic.add_cycles(id, 100_000_000_000_000);
        pic.install_canister(id, wasm, Encode!().unwrap(), Some(controller));
        Store { pic, id, controller, front: principal(3) }
    }
    fn raw(&self, who: Principal, method: &str, arg: Vec<u8>) -> Vec<u8> {
        self.pic.update_call(self.id, who, method, arg).unwrap_or_else(|e| panic!("{method}: {e:?}"))
    }
    fn update<T: for<'de> Deserialize<'de> + CandidType>(&self, who: Principal, method: &str, arg: Vec<u8>) -> T {
        Decode!(&self.raw(who, method, arg), T).unwrap()
    }
    fn query<T: for<'de> Deserialize<'de> + CandidType>(&self, who: Principal, method: &str, arg: Vec<u8>) -> T {
        let reply = self.pic.query_call(self.id, who, method, arg).unwrap_or_else(|e| panic!("{method}: {e:?}"));
        Decode!(&reply, T).unwrap()
    }
    /// A front-end query that answers `Result<T, text>`.
    fn fq<T: for<'de> Deserialize<'de> + CandidType>(&self, method: &str, arg: Vec<u8>) -> T {
        let r: Result<T, String> = self.query(self.front, method, arg);
        r.unwrap_or_else(|e| panic!("{method}: {e}"))
    }
    /// A front-end update that answers `Result<T, text>`.
    fn fu<T: for<'de> Deserialize<'de> + CandidType>(&self, method: &str, arg: Vec<u8>) -> T {
        let r: Result<T, String> = self.update(self.front, method, arg);
        r.unwrap_or_else(|e| panic!("{method}: {e}"))
    }
    fn controller_ok(&self, method: &str, arg: Vec<u8>) {
        let r: Result<(), String> = self.update(self.controller, method, arg);
        r.unwrap_or_else(|e| panic!("{method}: {e}"));
    }
    fn set_frontends(&self) {
        self.controller_ok("set_frontends", Encode!(&vec![self.front]).unwrap());
    }
    fn now_ns(&self) -> u64 {
        self.pic.get_time().as_nanos_since_unix_epoch()
    }
    fn stats(&self) -> StatsView {
        self.query(self.controller, "stats", Encode!().unwrap())
    }
    fn snapshot_all(&self) -> (u64, Vec<MsgMeta>) {
        let (mut after, mut all, mut seq) = (None, Vec::new(), None);
        loop {
            let page: Snapshot = self.fq("fe_snapshot", Encode!(&after, &500u32).unwrap());
            seq.get_or_insert(page.seq);
            after = page.msgs.last().map(|m| m.id);
            all.extend(page.msgs);
            if page.done {
                return (seq.unwrap(), all);
            }
        }
    }
    fn pull_many(&self, keys: &[SigningKey]) -> Vec<Result<Vec<Delivery>, String>> {
        let now_s = self.now_ns() / 1_000_000_000;
        let mut all = Vec::new();
        for chunk in keys.chunks(10) {
            let auths: Vec<SignedPull> = chunk
                .iter()
                .map(|k| {
                    let challenge = format!("eicp-{now_s}-abcd");
                    SignedPull { address: address(k), signature: sign(k, &challenge), challenge }
                })
                .collect();
            let got: Vec<Result<Vec<Delivery>, String>> =
                self.query(self.front, "pull_many", Encode!(&auths, &50u32).unwrap());
            all.extend(got);
        }
        all
    }
    fn outbound(&self) -> Vec<Outbound> {
        let r: Result<Vec<Outbound>, String> = self.query(self.front, "pull_outbound", Encode!(&50u32).unwrap());
        r.unwrap()
    }
    fn balance(&self) -> u128 {
        self.pic.cycle_balance(self.id)
    }
    /// Cycles one ingress update costs the canister, and the instructions that implies.
    fn measure(&self, label: &str, method: &str, arg: Vec<u8>) -> Vec<u8> {
        let len = arg.len() as u128;
        let before = self.balance();
        let reply = self.raw(self.front, method, arg);
        let cycles = before - self.balance();
        // Application subnet (13 nodes): 1.2 M + 2000 per byte to take in the message, 5 M per
        // execution plus 4 per 10 instructions.
        let instructions = cycles.saturating_sub(1_200_000 + 2_000 * len + 5_000_000) * 10 / 4;
        println!("CYCLES {label}: {cycles} cycles, arg {len} bytes, about {instructions} instructions");
        reply
    }
}

fn cancel_frame(key: &SigningKey, txid: &str) -> String {
    serde_json::json!({"type": "CancelTx", "address": address(key), "epicboxtxid": txid,
        "signature": sign(key, txid), "cancelrequestid": "r1"})
    .to_string()
}

#[test]
fn version_and_setup() {
    let s = Store::install(wasm("EPICBOX_NEW_WASM"));
    let v: Version = s.query(principal(9), "version", Encode!().unwrap());
    assert_eq!((v.api_version, v.core.as_str()), (1, "0.1.0"));
    println!("version {v:?}");
    let none: Vec<Principal> = s.query(principal(9), "frontends", Encode!().unwrap());
    assert!(none.is_empty());
    // Only controllers set the lists.
    // A front-end is no controller: refused at ingress.
    assert!(s.pic.update_call(s.id, s.front, "set_frontends", Encode!(&vec![s.front]).unwrap()).is_err());
    s.set_frontends();
    let got: Vec<Principal> = s.query(principal(9), "frontends", Encode!().unwrap());
    assert_eq!(got, vec![s.front]);
    assert!(s.pic.update_call(s.id, s.front, "set_max_bytes", Encode!(&10_000u64).unwrap()).is_err());
    let stats: FeStats = s.fq("fe_stats", Encode!().unwrap());
    assert_eq!(stats.max_bytes, 1 << 30);
    s.controller_ok("set_max_bytes", Encode!(&10_000u64).unwrap());
    let stats: FeStats = s.fq("fe_stats", Encode!().unwrap());
    assert_eq!((stats.max_bytes, stats.messages_waiting), (10_000, 0));
    // An empty store answers the first snapshot page with seq 0.
    let first: Snapshot = s.fq("fe_snapshot", Encode!(&None::<u64>, &100u32).unwrap());
    assert_eq!(first, Snapshot { msgs: vec![], seq: 0, done: true });
    // Strangers: refused at ingress, and inside a query.
    let stranger = principal(9);
    assert!(s.pic.update_call(s.id, stranger, "fe_put", Encode!(&put(&signing(1), &signing(2), 0, None)).unwrap()).is_err());
    assert!(s.pic.update_call(s.id, stranger, "set_frontends", Encode!(&vec![stranger]).unwrap()).is_err());
    let r: Result<FeStats, String> = s.query(stranger, "fe_stats", Encode!().unwrap());
    assert_eq!(r.unwrap_err(), "Unauthorized.");
    let r: FeChanges = s.query(stranger, "fe_changes", Encode!(&0u64).unwrap());
    assert_eq!(r, FeChanges::Err("Unauthorized.".into()));
    // Update calls per caller: the controller's set_frontends and set_max_bytes. Calls refused
    // at ingress never ran.
    let counts: Vec<(Principal, u64, u64)> = s.query(s.controller, "caller_counts", Encode!().unwrap());
    assert_eq!(counts.iter().map(|c| (c.0, c.1)).collect::<Vec<_>>(), vec![(s.controller, 2)]);
    assert!(counts[0].2 > 0 && counts[0].2 <= s.now_ns());
    let seen_by_front: Vec<(Principal, u64, u64)> = s.query(s.front, "caller_counts", Encode!().unwrap());
    assert_eq!(seen_by_front, counts);
    assert!(s.pic.query_call(s.id, stranger, "caller_counts", Encode!().unwrap()).is_err());
}

#[test]
fn put_fetch_ack_and_the_change_log() {
    let s = Store::install(wasm("EPICBOX_NEW_WASM"));
    s.set_frontends();
    let (alice, bob) = (signing(1), signing(2));
    let reply = s.measure("fe_put (local, 3 KiB)", "fe_put", Encode!(&put(&alice, &bob, 0, None)).unwrap());
    let Ok(FePutResult::Stored(a)) = Decode!(&reply, Result<FePutResult, String>).unwrap() else { panic!() };
    let again: FePutResult = s.fu("fe_put", Encode!(&put(&alice, &bob, 0, None)).unwrap());
    assert_eq!(again, FePutResult::Duplicate(a));
    let b = match s.fu("fe_put", Encode!(&put(&alice, &bob, 1, Some(TX))).unwrap()) {
        FePutResult::Stored(b) => b,
        other => panic!("{other:?}"),
    };
    let c = match s.fu("fe_put", Encode!(&put(&alice, &bob, 2, Some(TX))).unwrap()) {
        FePutResult::Stored(c) => c,
        other => panic!("{other:?}"),
    };
    let (seq, all) = s.snapshot_all();
    assert_eq!((seq, all.iter().map(|m| m.id).collect::<Vec<_>>()), (3, vec![a, b, c]));
    assert_eq!(all[1].txid.as_deref(), Some(TX));
    let got: Vec<FeMessage> = s.fq("fe_fetch", Encode!(&vec![c, a]).unwrap());
    assert_eq!(got.iter().map(|m| m.id).collect::<Vec<_>>(), vec![c, a]);
    assert_eq!(got[1].from, address(&alice));

    let ack = vec![QueueIds { queue: address(&bob), ids: vec![a] }];
    let reply = s.measure("fe_ack (one id)", "fe_ack", Encode!(&ack).unwrap());
    assert_eq!(Decode!(&reply, Result<u64, String>).unwrap(), Ok(1));
    // b and c share a txid: acking one takes both.
    let removed: u64 = s.fu("fe_ack", Encode!(&vec![QueueIds { queue: address(&bob), ids: vec![b] }]).unwrap());
    assert_eq!(removed, 2);
    let FeChanges::Ok(page) = s.query::<FeChanges>(s.front, "fe_changes", Encode!(&0u64).unwrap()) else { panic!() };
    // One log entry per id removed; consecutive removals from a queue come as one change.
    assert_eq!(page.seq, 6);
    assert_eq!(page.changes.len(), 4);
    assert_eq!(page.changes[3], Change::Removed(QueueIds { queue: address(&bob), ids: vec![a, b, c] }));
    let stats: FeStats = s.fq("fe_stats", Encode!().unwrap());
    assert_eq!((stats.messages_waiting, stats.bytes), (0, 0));

    // The old post path costs, for comparison, and its message shows in the log.
    s.controller_ok("set_local_domains", Encode!(&vec![format!("{LOCAL}:443")]).unwrap());
    s.controller_ok("add_poster", Encode!(&s.front).unwrap());
    let reply = s.measure("post (old path, 2 KiB)", "post", Encode!(&slate(&alice, &bob, LOCAL, 9)).unwrap());
    Decode!(&reply, Result<String, String>).unwrap().unwrap();
    let FeChanges::Ok(page) = s.query::<FeChanges>(s.front, "fe_changes", Encode!(&6u64).unwrap()) else { panic!() };
    assert!(matches!(&page.changes[..], [Change::Put(m)] if m.queue == address(&bob)));
}

#[test]
fn forwards_cancel_and_challenges() {
    let s = Store::install(wasm("EPICBOX_NEW_WASM"));
    s.set_frontends();
    let (alice, bob) = (signing(1), signing(2));
    let now = s.now_ns();
    for (n, (from, to)) in [(&alice, &bob), (&bob, &alice)].into_iter().enumerate() {
        let r: FePutResult = s.fu("fe_put", Encode!(&put(from, to, n as u64, Some(TX))).unwrap());
        assert!(matches!(r, FePutResult::Stored(_)), "{r:?}");
    }
    let unanswered: u64 = s.fq("fe_unanswered", Encode!(&(now + TTL_NS)).unwrap());
    assert_eq!(unanswered, 0);

    // A PostSlate forward to a peer, delivered after one retry.
    let str = body(&bob, "b.example", 7, 2000);
    let frame = serde_json::json!({"type": "PostSlate", "from": address(&alice), "to": address(&bob), "str": str,
        "signature": sign(&alice, &str)})
    .to_string();
    let fwd = FeForward {
        peer: PEER.into(),
        kind: ForwardKind::PostSlate,
        frame,
        txid: None,
        tx_keys: vec![],
        expires_ns: now + TTL_NS,
    };
    assert!(s.fu::<bool>("fe_put_forward", Encode!(&fwd).unwrap()));
    assert!(!s.fu::<bool>("fe_put_forward", Encode!(&fwd).unwrap()));
    let peers: Vec<String> = s.fq("fe_forward_peers_due", Encode!().unwrap());
    assert_eq!(peers, vec![PEER.to_string()]);
    let rows: Vec<ForwardRow> = s.fq("fe_forwards_due", Encode!(&PEER, &10u32).unwrap());
    assert_eq!(rows.len(), 1);
    let busy = ForwardOutcome::Deferred { next_ns: now, error: "busy".into() };
    s.fu::<()>("fe_forward_results", Encode!(&vec![ForwardResult { id: rows[0].id, outcome: busy }]).unwrap());
    let rows: Vec<ForwardRow> = s.fq("fe_forwards_due", Encode!(&PEER, &10u32).unwrap());
    assert_eq!(rows[0].attempts, 0, "deferred counts no attempt");
    s.fu::<()>("fe_forward_results", Encode!(&vec![ForwardResult { id: rows[0].id, outcome: ForwardOutcome::Done }]).unwrap());
    assert!(s.fq::<Vec<String>>("fe_forward_peers_due", Encode!().unwrap()).is_empty());

    // Cancel: messages go, a tombstone stays, the peer gets one CancelTx.
    let info: TxInfo = s.fq("fe_tx_info", Encode!(&TX).unwrap());
    assert_eq!(info.participants.len(), 2);
    let cancel = FeCancel {
        txid: TX.into(),
        participants: vec![address(&alice), address(&bob)],
        receiver: Some(address(&bob)),
        forwards: vec![FeForward {
            peer: PEER.into(),
            kind: ForwardKind::CancelTx,
            frame: cancel_frame(&alice, TX),
            txid: None,
            tx_keys: vec![],
            expires_ns: now + TTL_NS,
        }],
    };
    let reply = s.measure("fe_cancel (two queues, one forward)", "fe_cancel", Encode!(&cancel).unwrap());
    let w = Decode!(&reply, Result<CancelWrite, String>).unwrap().unwrap();
    assert_eq!((w.queues.len(), w.forwards_queued), (2, 1));
    let info: TxInfo = s.fq("fe_tx_info", Encode!(&TX).unwrap());
    assert_eq!(info.tombstone.map(|t| t.acknowledged), Some(false));
    let late: FePutResult = s.fu("fe_put", Encode!(&put(&alice, &bob, 5, Some(TX))).unwrap());
    assert_eq!(late, FePutResult::Cancelled);
    let rows: Vec<ForwardRow> = s.fq("fe_forwards_due", Encode!(&PEER, &10u32).unwrap());
    assert_eq!(rows[0].kind, ForwardKind::CancelTx);
    let pending: Vec<String> = s.fq("fe_pending_cancels", Encode!(&address(&bob)).unwrap());
    assert_eq!(pending, vec![TX.to_string()]);
    s.fu::<()>("fe_ack_cancel", Encode!(&address(&bob), &TX).unwrap());
    assert!(s.fq::<Vec<String>>("fe_pending_cancels", Encode!(&address(&bob)).unwrap()).is_empty());
    let stats: FeStats = s.fq("fe_stats", Encode!().unwrap());
    assert_eq!((stats.messages_waiting, stats.tombstones, stats.forwards_waiting), (0, 1, 1));

    // Challenges are single-use.
    assert!(s.fu::<bool>("fe_use_challenge", Encode!(&"c1", &(now + 1_000_000_000)).unwrap()));
    assert!(!s.fu::<bool>("fe_use_challenge", Encode!(&"c1", &(now + 1_000_000_000)).unwrap()));
}

#[test]
fn upgrade_from_the_stable_version_keeps_everything() {
    let s = Store::install(wasm("EPICBOX_STABLE_WASM"));
    let (owner, far) = (principal(5), signing(1000));
    s.controller_ok("add_poster", Encode!(&s.front).unwrap());
    s.controller_ok("set_local_domains", Encode!(&vec![format!("{LOCAL}:443")]).unwrap());
    let keys: Vec<SigningKey> = (0..20).map(signing).collect();
    let mut ids = Vec::new();
    for round in 0..10u64 {
        for i in 0..20usize {
            let r: Result<String, String> =
                s.update(s.front, "post", Encode!(&slate(&keys[i], &keys[(i + 1) % 20], LOCAL, round * 100 + i as u64)).unwrap());
            ids.push(r.unwrap());
        }
    }
    for i in 0..3 {
        let r: Result<String, String> = s.update(s.front, "post", Encode!(&slate(&keys[0], &far, "b.example", 10_000 + i)).unwrap());
        r.unwrap();
    }
    let claim = format!("epicbox-icp claim {}", owner.to_text());
    let ok: Result<(), String> = s.update(owner, "claim", Encode!(&address(&keys[3]), &sign(&keys[3], &claim)).unwrap());
    ok.unwrap();
    let owned = |s: &Store| -> Result<Vec<Delivery>, String> {
        s.query(owner, "pull_owned", Encode!(&OwnerPull { address: address(&keys[3]), limit: 50 }).unwrap())
    };
    let changes = |s: &Store| -> Result<(u64, Vec<String>), String> { s.query(s.front, "changes_since", Encode!(&0u64).unwrap()) };
    let (stats, mail, outbound, held, feed) = (s.stats(), s.pull_many(&keys), s.outbound(), owned(&s), changes(&s));
    assert_eq!((stats.messages, outbound.len(), held.as_ref().unwrap().len()), (203, 3, 10));

    s.pic.stop_canister(s.id, Some(s.controller)).unwrap();
    s.pic.upgrade_canister(s.id, wasm("EPICBOX_NEW_WASM"), Encode!().unwrap(), Some(s.controller)).unwrap();
    s.pic.start_canister(s.id, Some(s.controller)).unwrap();
    let counts: Vec<(Principal, u64, u64)> = s.query(s.controller, "caller_counts", Encode!().unwrap());
    assert!(counts.is_empty(), "the call counts start again at the upgrade");

    // The old API answers as before.
    assert_eq!(s.stats(), stats);
    assert_eq!(s.pull_many(&keys), mail);
    assert_eq!(s.outbound(), outbound);
    assert_eq!(owned(&s), held);
    assert_eq!(changes(&s), feed);
    // The front-end sees the same messages, indexed: a repost is a duplicate.
    s.set_frontends();
    let (seq, all) = s.snapshot_all();
    assert_eq!((seq, all.len()), (0, 200), "local messages only; the change log starts at the upgrade");
    let want: Vec<u64> = ids.iter().map(|id| id.trim_start_matches("icp").parse().unwrap()).collect();
    assert_eq!(all.iter().map(|m| m.id).collect::<Vec<_>>(), want);
    let first = slate(&keys[0], &keys[1], LOCAL, 0);
    let again = FePut {
        from: first.from,
        to: first.to,
        str: first.str,
        signature: first.signature,
        txid: None,
        txidsig: None,
        remote_endpoint: None,
    };
    let r: FePutResult = s.fu("fe_put", Encode!(&again).unwrap());
    assert_eq!(r, FePutResult::Duplicate(want[0]));
    // 10 senders already hold 10 each in a queue: the sender cap of 20 counts them.
    for n in 0..10u64 {
        let r: FePutResult = s.fu("fe_put", Encode!(&put(&keys[0], &keys[1], 500 + n, None)).unwrap());
        assert!(matches!(r, FePutResult::Stored(_)), "{n}: {r:?}");
    }
    let r: FePutResult = s.fu("fe_put", Encode!(&put(&keys[0], &keys[1], 600, None)).unwrap());
    assert_eq!(r, FePutResult::SenderCapped);
    let stats: FeStats = s.fq("fe_stats", Encode!().unwrap());
    assert_eq!((stats.messages_waiting, stats.forwards_waiting), (210, 3));
    // Old mail removed through the old API reaches the new log.
    let done: Result<u32, String> = s.update(owner, "made_owned", Encode!(&address(&keys[3]), &vec![ids[2].clone()]).unwrap());
    assert_eq!(done.unwrap(), 1);
    let FeChanges::Ok(page) = s.query::<FeChanges>(s.front, "fe_changes", Encode!(&10u64).unwrap()) else { panic!() };
    assert_eq!(page.changes, vec![Change::Removed(QueueIds { queue: address(&keys[3]), ids: vec![want[2]] })]);
}

/// Cycles burned by an installed canister that gets no calls, over one simulated hour.
#[test]
fn idle_cycles_per_hour() {
    let mut wasms = vec![("new".to_string(), wasm("EPICBOX_NEW_WASM"))];
    if let Ok(list) = std::env::var("EPICBOX_IDLE_WASMS") {
        for item in list.split(',').filter(|i| !i.is_empty()) {
            let (name, path) = item.split_once('=').expect("name=path");
            wasms.push((name.into(), std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))));
        }
    }
    for (name, wasm) in wasms {
        let s = Store::install(wasm);
        s.pic.advance_time(Duration::from_secs(1));
        s.pic.tick();
        let before = s.balance();
        // One-minute steps, so a timer of a minute or more fires as often as it would.
        for _ in 0..60 {
            s.pic.advance_time(Duration::from_secs(60));
            s.pic.tick();
        }
        let burned = before - s.balance();
        let status = s.pic.canister_status(s.id, Some(s.controller)).unwrap();
        println!(
            "IDLE {name}: {burned} cycles per hour, {} per day, memory {} bytes",
            burned * 24,
            status.memory_size
        );
    }
}
