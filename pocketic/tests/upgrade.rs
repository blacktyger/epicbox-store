//! Upgrades the installed heap version (ad7d370) to the stable-memory version in PocketIC and
//! checks that everything the old canister held is still there and still works.
//!
//! Needs the PocketIC server (`POCKET_IC_BIN`) and both modules:
//! `EPICBOX_OLD_WASM` (ad7d370) and `EPICBOX_NEW_WASM` (`./build.sh`).
//! `EPICBOX_UPGRADE_MESSAGES` sets how many messages the old canister holds (default 2000).

use std::time::Duration;

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use k256::ecdsa::signature::Signer;
use k256::ecdsa::{Signature, SigningKey};
use pocket_ic::{PocketIc, PocketIcBuilder};
use sha2::{Digest, Sha256};

// The types as the ad7d370 interface declares them: the new module must still answer these.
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
struct SignedMade {
    address: String,
    epicboxmsgid: String,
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
#[derive(CandidType, Deserialize, Clone, Debug)]
struct ForwardFailure {
    id: String,
    error: String,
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
#[derive(CandidType, Deserialize, Clone, Debug)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
#[derive(CandidType, Deserialize, Clone, Debug)]
struct HttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

const LOCAL: &str = "a.example";
const REMOTE: &str = "b.example";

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

/// A slate of about 2 KB, the size of a real one, different on every call.
fn slate(from: &SigningKey, to: &SigningKey, domain: &str, n: u64) -> PostSlate {
    let to_addr = address(to);
    let body = "ab".repeat(1000);
    let str = format!(
        r#"{{"destination":{{"public_key":"{to_addr}","domain":"{domain}","port":443}},"encrypted_message":"{body}","salt":"{n:016x}","nonce":"000000000000000000000000"}}"#
    );
    PostSlate {
        from: format!("{}@{domain}", address(from)),
        to: format!("{to_addr}@{domain}"),
        signature: sign(from, &str),
        str,
    }
}

struct Box {
    pic: PocketIc,
    id: Principal,
    controller: Principal,
}

impl Box {
    fn update<T: for<'de> Deserialize<'de> + CandidType>(&self, who: Principal, method: &str, arg: Vec<u8>) -> T {
        let reply = self.pic.update_call(self.id, who, method, arg).unwrap_or_else(|e| panic!("{method}: {e:?}"));
        Decode!(&reply, T).unwrap()
    }
    fn query<T: for<'de> Deserialize<'de> + CandidType>(&self, who: Principal, method: &str, arg: Vec<u8>) -> T {
        let reply = self.pic.query_call(self.id, who, method, arg).unwrap_or_else(|e| panic!("{method}: {e:?}"));
        Decode!(&reply, T).unwrap()
    }
    fn now_s(&self) -> u64 {
        self.pic.get_time().as_nanos_since_unix_epoch() / 1_000_000_000
    }
    fn pull_auth(&self, key: &SigningKey) -> SignedPull {
        let challenge = format!("eicp-{}-abcd", self.now_s());
        SignedPull { address: address(key), signature: sign(key, &challenge), challenge }
    }
    fn post(&self, poster: Principal, slate: &PostSlate) -> String {
        let r: Result<String, String> = self.update(poster, "post", Encode!(slate).unwrap());
        r.unwrap()
    }
    /// Ten mailboxes per call, which keeps each reply under the byte cap.
    fn pull_many(&self, who: Principal, keys: &[SigningKey]) -> Vec<Result<Vec<Delivery>, String>> {
        let mut all = Vec::new();
        for chunk in keys.chunks(10) {
            let auths: Vec<SignedPull> = chunk.iter().map(|k| self.pull_auth(k)).collect();
            let got: Vec<Result<Vec<Delivery>, String>> =
                self.query(who, "pull_many", Encode!(&auths, &50u32).unwrap());
            all.extend(got);
        }
        all
    }
    fn stats(&self) -> StatsView {
        self.query(self.controller, "stats", Encode!().unwrap())
    }
    fn outbound(&self, poster: Principal) -> Vec<Outbound> {
        let r: Result<Vec<Outbound>, String> = self.query(poster, "pull_outbound", Encode!(&50u32).unwrap());
        r.unwrap()
    }
    fn principals(&self, method: &str) -> Vec<Principal> {
        self.query(self.controller, method, Encode!().unwrap())
    }
    fn owned(&self, owner: Principal, key: &SigningKey) -> Vec<Delivery> {
        let req = OwnerPull { address: address(key), limit: 50 };
        let r: Result<Vec<Delivery>, String> = self.query(owner, "pull_owned", Encode!(&req).unwrap());
        r.unwrap()
    }
    fn upgrade(&self, wasm: &[u8]) {
        self.pic.stop_canister(self.id, Some(self.controller)).unwrap();
        self.pic.upgrade_canister(self.id, wasm.to_vec(), Encode!().unwrap(), Some(self.controller)).unwrap();
        self.pic.start_canister(self.id, Some(self.controller)).unwrap();
    }
    /// The last `post_upgrade:` line the canister logged.
    fn upgrade_log(&self) -> String {
        let logs = self.pic.fetch_canister_logs(self.id, self.controller).unwrap();
        logs.iter()
            .map(|r| String::from_utf8_lossy(&r.content).to_string())
            .filter(|l| l.contains("post_upgrade:"))
            .last()
            .expect("a post_upgrade log line")
    }
}

fn wasm(var: &str) -> Vec<u8> {
    let path = std::env::var(var).unwrap_or_else(|_| panic!("set {var}"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn principal(n: u8) -> Principal {
    Principal::from_slice(&[n; 29])
}

#[test]
fn upgrade_from_the_heap_version_keeps_everything() {
    let (old, new) = (wasm("EPICBOX_OLD_WASM"), wasm("EPICBOX_NEW_WASM"));
    let messages: u32 = std::env::var("EPICBOX_UPGRADE_MESSAGES").ok().and_then(|n| n.parse().ok()).unwrap_or(2000);
    let pic = PocketIcBuilder::new().with_application_subnet().build();
    let controller = principal(1);
    let id = pic.create_canister_with_settings(Some(controller), None);
    pic.add_cycles(id, 100_000_000_000_000);
    pic.install_canister(id, old, Encode!().unwrap(), Some(controller));
    let b = Box { pic, id, controller };
    let (operator, front, front2, owner) = (principal(2), principal(3), principal(4), principal(5));

    // Settings: an operator, a poster added by the controller and one added by the operator.
    let ok: Result<(), String> = b.update(controller, "set_operators", Encode!(&vec![operator]).unwrap());
    ok.unwrap();
    let ok: Result<(), String> = b.update(controller, "add_poster", Encode!(&front).unwrap());
    ok.unwrap();
    let ok: Result<(), String> = b.update(operator, "add_poster", Encode!(&front2).unwrap());
    ok.unwrap();
    let ok: Result<(), String> =
        b.update(controller, "set_local_domains", Encode!(&vec![format!("{LOCAL}:443")]).unwrap());
    ok.unwrap();

    // Local mail: 100 mailboxes, each sent `messages / 100` slates (at most 200), 20 per sender.
    let keys: Vec<SigningKey> = (0..100).map(signing).collect();
    let per = (messages / 100).clamp(1, 200);
    let mut n = 0u64;
    for round in 0..per {
        for i in 0..100usize {
            let from = if round < 20 { keys[i].clone() } else { signing(1_000_000 + (round / 20) * 100 + i as u32) };
            b.post(front, &slate(&from, &keys[(i + 1) % 100], LOCAL, n));
            n += 1;
        }
        if round == 0 {
            // One duplicate, which the old canister answers with the same id.
            let again = slate(&keys[0], &keys[1], LOCAL, 0);
            b.post(front, &again);
        }
    }
    // Mail for another relay, and a mailbox claimed by an owner.
    let (far, maker) = (signing(1000), signing(1001));
    let outbound_ids: Vec<String> =
        (0..3).map(|i| b.post(front2, &slate(&keys[0], &far, REMOTE, 10_000 + i))).collect();
    for i in 0..5 {
        b.post(front, &slate(&keys[2], &maker, LOCAL, 20_000 + i));
    }
    let claim = format!("epicbox-icp claim {}", owner.to_text());
    let ok: Result<(), String> = b.update(owner, "claim", Encode!(&address(&maker), &sign(&maker, &claim)).unwrap());
    ok.unwrap();
    // One message made over the signed path, one outbound failure, and one HTTPS post.
    let first = b.pull_many(front, &keys[1..2]).remove(0).unwrap().remove(0);
    let made = SignedMade {
        address: address(&keys[1]),
        signature: sign(&keys[1], &first.epicboxmsgid),
        epicboxmsgid: first.epicboxmsgid.clone(),
    };
    let ok: Result<(), String> = b.update(front, "made", Encode!(&made).unwrap());
    ok.unwrap();
    let failed = vec![ForwardFailure { id: outbound_ids[0].clone(), error: "refused".into() }];
    let ok: Result<(u32, u32), String> =
        b.update(front2, "outbound_done", Encode!(&Vec::<String>::new(), &failed).unwrap());
    ok.unwrap();
    let https = slate(&signing(2000), &keys[4], LOCAL, 30_000);
    let body = serde_json::json!({"from": https.from, "to": https.to, "str": https.str, "signature": https.signature});
    let req = HttpRequest {
        method: "POST".into(),
        url: "/v1/post".into(),
        headers: vec![],
        body: body.to_string().into_bytes(),
    };
    let r: HttpResponse = b.update(Principal::anonymous(), "http_request_update", Encode!(&req).unwrap());
    assert_eq!(r.status_code, 200, "{}", String::from_utf8_lossy(&r.body));

    // What the old canister holds.
    let stats = b.stats();
    let (posters, operators) = (b.principals("posters"), b.principals("operators"));
    let mail = b.pull_many(front, &keys);
    let outbound = b.outbound(front);
    let owned = b.owned(owner, &maker);
    assert_eq!(stats.messages, u64::from(per) * 100 + 5 + 1 + 3 - 1);
    // The failed forward waits out its backoff.
    assert_eq!(outbound.len(), 2);
    assert_eq!(owned.len(), 5);

    b.upgrade(&new);
    let log = b.upgrade_log();
    println!("migration of {} held: {log}", stats.messages);
    assert!(log.contains("migrated=true"), "{log}");

    assert_eq!(b.stats(), stats);
    assert_eq!(b.principals("posters"), posters);
    assert_eq!(b.principals("operators"), operators);
    assert_eq!(b.pull_many(front, &keys), mail);
    assert_eq!(b.outbound(front), outbound);
    assert_eq!(b.owned(owner, &maker), owned);
    // The single pull still answers with the oldest message.
    let one: Result<Option<Delivery>, String> = b.query(front, "pull", Encode!(&b.pull_auth(&keys[1])).unwrap());
    assert_eq!(one.unwrap().as_ref(), mail[1].as_ref().unwrap().first());

    // The migration logged every mailbox it filled; later mail moves the cursor.
    let changes = |cursor: u64| -> (u64, Vec<String>) {
        let r: Result<(u64, Vec<String>), String> = b.query(front, "changes_since", Encode!(&cursor).unwrap());
        r.unwrap()
    };
    let mut cursor = 0;
    let mut queues = std::collections::BTreeSet::new();
    loop {
        let (next, got) = changes(cursor);
        queues.extend(got);
        if next == cursor {
            break;
        }
        cursor = next;
    }
    assert!(queues.contains(&address(&keys[1])) && queues.contains(&address(&maker)));
    assert_eq!(changes(cursor), (cursor, vec![]));
    let fresh = b.post(front, &slate(&signing(2001), &keys[6], LOCAL, 40_000));
    assert_eq!(changes(cursor), (cursor + 1, vec![address(&keys[6])]));
    let reply = b.pull_many(front, &keys[6..7]).remove(0).unwrap();
    assert_eq!(reply.last().unwrap().epicboxmsgid, fresh);

    // Who added each poster survived: the operator removes only the one it added.
    let refused: Result<(), String> = b.update(operator, "remove_poster", Encode!(&front).unwrap());
    assert!(refused.is_err());
    let ok: Result<(), String> = b.update(operator, "remove_poster", Encode!(&front2).unwrap());
    ok.unwrap();
    // The owner still makes its messages; the outbound failure still counts its attempt.
    let ids: Vec<String> = owned.iter().take(2).map(|d| d.epicboxmsgid.clone()).collect();
    let done: Result<u32, String> = b.update(owner, "made_owned", Encode!(&address(&maker), &ids).unwrap());
    assert_eq!(done.unwrap(), 2);
    b.pic.advance_time(Duration::from_secs(120));
    b.pic.tick();
    assert_eq!(b.outbound(front).iter().find(|o| o.id == outbound_ids[0]).unwrap().attempts, 1);

    // The filter now refuses ingress from strangers before it runs.
    let stranger = principal(9);
    let err =
        b.pic.update_call(b.id, stranger, "post", Encode!(&slate(&signing(2002), &keys[8], LOCAL, 50_000)).unwrap());
    assert!(err.is_err(), "a stranger's post was accepted");
    let err = b.pic.update_call(b.id, stranger, "stats", Encode!().unwrap());
    assert!(err.is_err(), "a stranger's update-call to a query was accepted");

    // A second upgrade opens the stable layout as it is.
    let before = b.stats();
    b.upgrade(&new);
    let log = b.upgrade_log();
    println!("reopen of {} held: {log}", before.messages);
    assert!(log.contains("migrated=false"), "{log}");
    assert_eq!(b.stats(), before);

    // The timer sweeps what is past retention.
    b.pic.advance_time(Duration::from_secs(7 * 24 * 3600 + 120));
    for _ in 0..20 {
        b.pic.advance_time(Duration::from_secs(3601));
        b.pic.tick();
        if b.stats().messages == 0 {
            break;
        }
    }
    let swept = b.stats();
    assert_eq!((swept.messages, swept.outbound), (0, 0), "{swept:?}");
    assert_eq!(swept.counters.expired, before.messages);
}
