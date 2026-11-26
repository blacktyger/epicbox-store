//! Epicbox store: the queues of an Epicbox relay, kept in an ICP canister.
//!
//! Front-ends speak the Epicbox websocket protocol (3.0.0) to wallets and turn each frame into a
//! call here; other canisters call it directly, and any HTTPS client can use `/v1/` (`http.rs`).
//! The canister checks every signature itself, so a front-end can neither forge a message nor
//! read a queue without the wallet's signature over a fresh challenge.
//!
//! Semantics follow Epicbox relays: a post is accepted when `signature` verifies over `str` for
//! the key in `from`; the queue is the key in `str.destination.public_key`; messages wait until
//! `Made` or 7 days.

pub mod callers;
pub mod frontend;
pub mod http;
mod index;
pub mod inspect;
pub mod layout;
pub mod store;

use std::cell::RefCell;
use std::time::Duration;

use candid::Principal;
use frontend::{
    CancelWrite, FeCancel, FeChanges, FeForward, FeMessage, FePut, FePutResult, FeStats, ForwardResult, ForwardRow,
    QueueIds, Snapshot, TxInfo,
};
use ic_stable_structures::DefaultMemoryImpl;
use store::{
    Delivery, ForwardFailure, LegacyState, Outbound, OwnerPull, PostSlate, REPLY_BYTES, SignedMade, SignedPull, State,
    StatsView,
};

fn require_poster() -> Result<(), String> {
    let who = caller();
    if ic_cdk::api::is_controller(&who) || with_state(|s| s.is_poster(&who)) {
        Ok(())
    } else {
        Err("Unauthorized.".into())
    }
}

/// Messages for other relays, for a front-end to deliver. Front-ends only.
#[ic_cdk::query]
fn pull_outbound(limit: u32) -> Result<Vec<Outbound>, String> {
    require_poster()?;
    Ok(with_state(|s| s.pull_outbound(limit, now_ns())))
}

/// What a front-end delivered and what failed. Returns (removed, dropped after too many tries).
#[ic_cdk::update]
fn outbound_done(delivered: Vec<String>, failed: Vec<ForwardFailure>) -> Result<(u32, u32), String> {
    count_call();
    require_poster()?;
    Ok(with_state_mut(|s| s.outbound_done(&delivered, &failed, now_ns())))
}

/// The `domain:port` names this store answers for; everything else is forwarded.
#[ic_cdk::update]
fn set_local_domains(domains: Vec<String>) -> Result<(), String> {
    count_call();
    require_controller()?;
    with_state_mut(|s| s.set_local_domains(&domains));
    Ok(())
}

thread_local! {
    /// Set once, by `init` or `post_upgrade`: a second `State::open` over the same memory would
    /// lay a second memory manager over the first.
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    /// Update calls per caller since the last install or upgrade (`callers.rs`).
    static CALLERS: RefCell<callers::Callers> = RefCell::new(callers::Callers::default());
}

/// Counts an update call against its caller: heap only. Every `#[update]` starts with it.
fn count_call() {
    CALLERS.with(|c| c.borrow_mut().record(caller(), now_ns()));
}

fn with_state<R>(f: impl FnOnce(&State) -> R) -> R {
    STATE.with(|s| f(s.borrow().as_ref().expect("state opened in init or post_upgrade")))
}

fn with_state_mut<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(s.borrow_mut().as_mut().expect("state opened in init or post_upgrade")))
}

/// How often the timer sweeps, and how many entries of each kind one sweep removes at most. Each run
/// is billed as two update executions whatever it removes (about 26 M cycles here), so hourly: reads
/// already treat anything past retention as gone.
const SWEEP_EVERY: Duration = Duration::from_secs(3600);
const SWEEP_BATCH: usize = 500;

fn start_sweeping() {
    ic_cdk_timers::set_timer_interval(SWEEP_EVERY, || async { with_state_mut(|s| s.sweep(now_ns(), SWEEP_BATCH)) });
}

fn now_ns() -> u64 {
    ic_cdk::api::time()
}

fn caller() -> Principal {
    ic_cdk::api::msg_caller()
}

fn require_controller() -> Result<(), String> {
    if ic_cdk::api::is_controller(&caller()) { Ok(()) } else { Err("controllers only".into()) }
}

/// Additive settings (`add_poster`, `add_local_domain`): a controller or an operator.
fn require_operator() -> Result<(), String> {
    let who = caller();
    let controller = ic_cdk::api::is_controller(&who);
    if with_state(|s| s.may_operate(&who, controller)) { Ok(()) } else { Err("controllers or operators only".into()) }
}

/// Posts a message. Callers: front-ends and canisters on the poster list, or a controller.
#[ic_cdk::update]
fn post(slate: PostSlate) -> Result<String, String> {
    count_call();
    let who = caller();
    let allowed = ic_cdk::api::is_controller(&who) || with_state(|s| s.is_poster(&who));
    if !allowed {
        return Err("Unauthorized poster.".into());
    }
    with_state_mut(|s| s.post(slate, who, now_ns()))
}

/// The oldest pending message for an address, for a wallet that signed a fresh challenge
/// (`eicp-<unix seconds>-<random>`, at most 20 minutes old).
#[ic_cdk::query]
fn pull(auth: SignedPull) -> Result<Option<Delivery>, String> {
    with_state(|s| s.pull_signed(&auth, now_ns()))
}

/// Up to `limit` pending messages for each of several addresses at once, each with its own
/// signature: the one-connection-per-mailbox limit of the websocket protocol does not apply here.
#[ic_cdk::query]
fn pull_many(auths: Vec<SignedPull>, limit: u32) -> Vec<Result<Vec<Delivery>, String>> {
    with_state(|s| {
        let mut budget = REPLY_BYTES;
        auths.iter().take(64).map(|a| s.pull_many_signed(a, limit, now_ns(), &mut budget)).collect()
    })
}

/// Acknowledges a message with the address key's signature over its id, as `Made` does.
#[ic_cdk::update]
fn made(made: SignedMade) -> Result<(), String> {
    count_call();
    with_state_mut(|s| s.made_signed(&made, now_ns()))
}

/// Binds an address to the calling principal, proven by the address key's signature over
/// `epicbox-icp claim <principal>`. The owner may then pull and acknowledge without signing.
#[ic_cdk::update]
fn claim(address: String, signature: String) -> Result<(), String> {
    count_call();
    let who = caller();
    with_state_mut(|s| s.claim(&address, &signature, who))
}

#[ic_cdk::query]
fn pull_owned(req: OwnerPull) -> Result<Vec<Delivery>, String> {
    let who = caller();
    with_state(|s| s.pull_owned(&req, who, now_ns()))
}

#[ic_cdk::update]
fn made_owned(address: String, ids: Vec<String>) -> Result<u32, String> {
    count_call();
    let who = caller();
    with_state_mut(|s| s.made_owned(&address, &ids, who, now_ns()))
}

#[ic_cdk::query]
fn stats() -> StatsView {
    with_state(|s| s.stats_view())
}

#[derive(candid::CandidType, serde::Deserialize)]
pub struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(candid::CandidType)]
struct HttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    upgrade: Option<bool>,
}

fn respond(r: http::Response) -> HttpResponse {
    HttpResponse {
        status_code: r.status,
        headers: http::headers(),
        body: r.body.into_bytes(),
        upgrade: r.upgrade.then_some(true),
    }
}

/// Epicbox over HTTPS (see `http.rs`) and `GET /stats` for the relay's web page. Use the raw
/// gateway domain: these answers are not certified.
#[ic_cdk::query]
fn http_request(req: HttpRequest) -> HttpResponse {
    let path = req.url.split('?').next().unwrap_or_default();
    if req.method == "GET" && (path == "/stats" || path == "/stats.json") {
        let mut v = with_state(|s| http::stats(s, now_ns()));
        v["canister"] = ic_cdk::api::canister_self().to_text().into();
        v["cycles"] = ic_cdk::api::canister_cycle_balance().to_string().into();
        return respond(http::Response { status: 200, body: v.to_string(), upgrade: false });
    }
    let r = http::Request { method: &req.method, url: &req.url, body: &req.body };
    respond(with_state(|s| http::query(s, &r, now_ns())))
}

#[ic_cdk::update]
fn http_request_update(req: HttpRequest) -> HttpResponse {
    count_call();
    let r = http::Request { method: &req.method, url: &req.url, body: &req.body };
    respond(with_state_mut(|s| http::update(s, &r, now_ns())))
}

#[ic_cdk::update]
fn add_poster(p: Principal) -> Result<(), String> {
    count_call();
    require_operator()?;
    let (who, controller) = (caller(), ic_cdk::api::is_controller(&caller()));
    with_state_mut(|s| s.add_poster(p, &who, controller));
    Ok(())
}

/// A controller removes any poster; an operator only the posters it added.
#[ic_cdk::update]
fn remove_poster(p: Principal) -> Result<(), String> {
    count_call();
    let (who, controller) = (caller(), ic_cdk::api::is_controller(&caller()));
    with_state_mut(|s| s.remove_poster(&p, &who, controller))
}

#[ic_cdk::query]
fn posters() -> Vec<Principal> {
    with_state(|s| s.posters().iter().copied().collect())
}

/// Adds one domain this store answers for. Controllers or operators; replacing the whole list
/// (`set_local_domains`) stays with the controllers.
#[ic_cdk::update]
fn add_local_domain(domain: String) -> Result<String, String> {
    count_call();
    require_operator()?;
    Ok(with_state_mut(|s| s.add_local_domain(&domain)))
}

/// Replaces the operator list. Controllers only.
#[ic_cdk::update]
fn set_operators(operators: Vec<Principal>) -> Result<(), String> {
    count_call();
    require_controller()?;
    with_state_mut(|s| s.set_operators(operators.into_iter().collect()));
    Ok(())
}

#[ic_cdk::query]
fn operators() -> Vec<Principal> {
    with_state(|s| s.operators().iter().copied().collect())
}

/// Refuses ingress junk before the canister pays for it (`inspect.rs`).
#[ic_cdk::inspect_message]
fn inspect_message() {
    let caller = inspect::Caller { who: caller(), controller: ic_cdk::api::is_controller(&caller()) };
    let (method, arg) = (ic_cdk::api::msg_method_name(), ic_cdk::api::msg_arg_data());
    match with_state(|s| inspect::inspect(s, &method, &arg, &caller, now_ns())) {
        Ok(()) => ic_cdk::api::accept_message(),
        Err(e) => ic_cdk::trap(format!("Refused: {e}")),
    }
}

/// The queues that got mail after `cursor`, and the cursor to ask from next (docs/STORAGE.md).
/// Front-ends only: it tells which mailboxes are active, though not what they hold.
#[ic_cdk::query]
fn changes_since(cursor: u64) -> Result<(u64, Vec<String>), String> {
    require_poster()?;
    Ok(with_state(|s| s.changes_since(cursor)))
}

#[ic_cdk::init]
fn init() {
    STATE.with(|s| *s.borrow_mut() = Some(State::open(DefaultMemoryImpl::default())));
    start_sweeping();
}

/// No `pre_upgrade`: the state lives in stable memory. The first upgrade from the heap version
/// finds its Candid blob (`stable_save` writes "DIDL" first) and moves it into the stable layout.
#[ic_cdk::post_upgrade]
fn post_upgrade() {
    let mut magic = [0u8; 4];
    if ic_cdk::stable::stable_size() > 0 {
        ic_cdk::stable::stable_read(0, &mut magic);
    }
    let migrated = &magic == b"DIDL";
    let state = if migrated {
        let (legacy,): (LegacyState,) = ic_cdk::storage::stable_restore().expect("read the saved state");
        State::from_legacy(legacy, DefaultMemoryImpl::default())
    } else {
        State::open(DefaultMemoryImpl::default())
    };
    let held = state.held();
    STATE.with(|s| *s.borrow_mut() = Some(state));
    start_sweeping();
    ic_cdk::println!(
        "post_upgrade: migrated={migrated} held={held} instructions={}",
        ic_cdk::api::instruction_counter()
    );
}

/// The canister and core versions, and the front-end API version.
#[ic_cdk::query]
fn version() -> frontend::Version {
    frontend::version()
}

/// Replaces the principals that may call the `fe_*` methods. Controllers only.
#[ic_cdk::update]
fn set_frontends(frontends: Vec<Principal>) -> Result<(), String> {
    count_call();
    require_controller()?;
    with_state_mut(|s| s.set_frontends(&frontends));
    Ok(())
}

#[ic_cdk::query]
fn frontends() -> Vec<Principal> {
    with_state(|s| s.frontends())
}

/// Update calls per caller since the last install or upgrade: (caller, calls, last call ns).
/// Controllers and front-ends only.
#[ic_cdk::query]
fn caller_counts() -> Vec<(Principal, u64, u64)> {
    let who = caller();
    if !ic_cdk::api::is_controller(&who) && !with_state(|s| s.is_frontend(&who)) {
        ic_cdk::trap("Unauthorized.");
    }
    CALLERS.with(|c| c.borrow().list())
}

/// The most bytes of `str` the store holds, messages and forwards together. Controllers only.
#[ic_cdk::update]
fn set_max_bytes(max_bytes: u64) -> Result<(), String> {
    count_call();
    require_controller()?;
    with_state_mut(|s| s.set_max_bytes(max_bytes));
    Ok(())
}

/// The fe_* gate: callers in the `frontends` set only. Queries check here too, since
/// `inspect_message` sees ingress updates only.
fn require_frontend() -> Result<(), String> {
    if with_state(|s| s.is_frontend(&caller())) { Ok(()) } else { Err("Unauthorized.".into()) }
}

#[ic_cdk::update]
fn fe_put(put: FePut) -> Result<FePutResult, String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_put(put, caller(), now_ns()))
}

#[ic_cdk::update]
fn fe_put_forward(forward: FeForward) -> Result<bool, String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_put_forward(forward, caller(), now_ns()))
}

#[ic_cdk::query]
fn fe_snapshot(after: Option<u64>, limit: u32) -> Result<Snapshot, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_snapshot(after, limit, now_ns())))
}

#[ic_cdk::query]
fn fe_changes(seq: u64) -> FeChanges {
    if let Err(e) = require_frontend() {
        return FeChanges::Err(e);
    }
    with_state(|s| s.fe_changes(seq))
}

#[ic_cdk::query]
fn fe_fetch(ids: Vec<u64>) -> Result<Vec<FeMessage>, String> {
    require_frontend()?;
    with_state(|s| s.fe_fetch(&ids, now_ns()))
}

#[ic_cdk::update]
fn fe_ack(acks: Vec<QueueIds>) -> Result<u64, String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_ack(&acks, now_ns()))
}

#[ic_cdk::query]
fn fe_forward_peers_due() -> Result<Vec<String>, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_forward_peers_due(now_ns())))
}

#[ic_cdk::query]
fn fe_forwards_due(peer: String, limit: u32) -> Result<Vec<ForwardRow>, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_forwards_due(&peer, limit, now_ns())))
}

#[ic_cdk::update]
fn fe_forward_results(results: Vec<ForwardResult>) -> Result<(), String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_forward_results(&results))
}

#[ic_cdk::query]
fn fe_tx_info(txid: String) -> Result<TxInfo, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_tx_info(&txid)))
}

#[ic_cdk::update]
fn fe_cancel(cancel: FeCancel) -> Result<CancelWrite, String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_cancel(&cancel, caller(), now_ns()))
}

#[ic_cdk::query]
fn fe_pending_cancels(receiver: String) -> Result<Vec<String>, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_pending_cancels(&receiver)))
}

#[ic_cdk::update]
fn fe_ack_cancel(receiver: String, txid: String) -> Result<(), String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_ack_cancel(&receiver, &txid));
    Ok(())
}

#[ic_cdk::update]
fn fe_use_challenge(key: String, expires_ns: u64) -> Result<bool, String> {
    count_call();
    require_frontend()?;
    with_state_mut(|s| s.fe_use_challenge(&key, expires_ns, now_ns()))
}

#[ic_cdk::query]
fn fe_stats() -> Result<FeStats, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_stats(now_ns())))
}

#[ic_cdk::query]
fn fe_unanswered(before_ns: u64) -> Result<u64, String> {
    require_frontend()?;
    Ok(with_state(|s| s.fe_unanswered(before_ns)))
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    /// The method names of a Candid service text, in order.
    fn methods(did: &str) -> Vec<String> {
        let service = &did[did.find("service").expect("a service")..];
        service
            .lines()
            .filter_map(|l| l.trim().split_once(" : ").map(|(name, _)| name.trim_matches('"').to_string()))
            .filter(|n| !n.starts_with("//") && !n.contains(' '))
            .collect()
    }

    /// `epicbox-store.did` lists the methods the canister exports, no more and no fewer.
    #[test]
    fn the_did_file_matches_the_exports() {
        let exported = super::__export_service();
        let mut want = methods(&exported);
        let mut have = methods(include_str!("../epicbox-store.did"));
        want.sort();
        have.sort();
        assert_eq!(have, want, "exported service:\n{exported}");
    }
}
