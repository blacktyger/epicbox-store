//! The ingress filter (`canister_inspect_message`): refuses junk before the canister pays for it.
//!
//! It runs for ingress messages only, on one node, and costs the canister nothing. Calls from
//! other canisters skip it, so the update methods keep their own checks; this filter runs the
//! same ones (`State::check_post`, `check_made`, `check_claim`) and adds the caller gates and
//! argument size bounds. A refusal here is advisory to the protocol: a node that skips the filter
//! only lets the update run its own checks.

use candid::{Decode, Principal};

use crate::store::{MAX_STR, PostSlate, Route, SignedMade, State, check_claim, check_made};
use crate::{HttpRequest, http};

/// The largest `post` argument: `str` at its limit plus the addresses and the signature.
const MAX_POST_ARG: usize = MAX_STR + 4 * 1024;
/// `made` and `claim`: an address, an id and a signature.
const MAX_SMALL_ARG: usize = 4 * 1024;
/// Settings and lists of ids.
const MAX_LIST_ARG: usize = 64 * 1024;
/// `http_request_update`: JSON escaping can double `str`; the gateway adds the headers.
const MAX_HTTP_ARG: usize = 2 * MAX_STR + 32 * 1024;

/// Who sent an ingress message.
pub struct Caller {
    pub who: Principal,
    pub controller: bool,
}

/// Whether an ingress message to `method` with candid argument `arg` may run.
pub fn inspect(state: &State, method: &str, arg: &[u8], caller: &Caller, now_ns: u64) -> Result<(), String> {
    let poster = caller.controller || state.is_poster(&caller.who);
    let operator = state.may_operate(&caller.who, caller.controller);
    let frontend = state.is_frontend(&caller.who);
    let bound = |max: usize| if arg.len() > max { Err(format!("argument over {max} bytes")) } else { Ok(()) };
    let gate = |ok: bool| if ok { Ok(()) } else { Err("Unauthorized.".to_string()) };
    match method {
        "post" => {
            bound(MAX_POST_ARG)?;
            gate(poster)?;
            let slate = Decode!(arg, PostSlate).map_err(|e| e.to_string())?;
            state.check_post(&slate, Route::Poster, now_ns).map(drop)
        }
        "made" => {
            bound(MAX_SMALL_ARG)?;
            check_made(&Decode!(arg, SignedMade).map_err(|e| e.to_string())?).map(drop)
        }
        "claim" => {
            bound(MAX_SMALL_ARG)?;
            let (address, signature) = Decode!(arg, String, String).map_err(|e| e.to_string())?;
            check_claim(&address, &signature, &caller.who).map(drop)
        }
        "made_owned" => {
            bound(MAX_LIST_ARG)?;
            let (address, _ids) = Decode!(arg, String, Vec<String>).map_err(|e| e.to_string())?;
            state.owned_key(&address, caller.who).map(drop)
        }
        "http_request_update" => {
            bound(MAX_HTTP_ARG)?;
            let req = Decode!(arg, HttpRequest).map_err(|e| e.to_string())?;
            http::inspect(state, &http::Request { method: &req.method, url: &req.url, body: &req.body }, now_ns)
        }
        "outbound_done" => {
            bound(MAX_LIST_ARG)?;
            gate(poster)
        }
        "add_poster" | "add_local_domain" | "remove_poster" => {
            bound(MAX_SMALL_ARG)?;
            gate(operator)
        }
        "fe_put" | "fe_put_forward" => {
            bound(MAX_POST_ARG)?;
            gate(frontend)
        }
        "fe_cancel" => {
            bound(MAX_POST_ARG)?;
            gate(frontend)
        }
        "fe_ack" | "fe_forward_results" | "fe_ack_cancel" | "fe_use_challenge" => {
            bound(MAX_LIST_ARG)?;
            gate(frontend)
        }
        "fe_snapshot" | "fe_changes" | "fe_fetch" | "fe_forward_peers_due" | "fe_forwards_due" | "fe_tx_info"
        | "fe_pending_cancels" | "fe_stats" | "fe_unanswered" => {
            bound(MAX_LIST_ARG)?;
            gate(frontend)
        }
        "caller_counts" => {
            bound(MAX_SMALL_ARG)?;
            gate(caller.controller || frontend)
        }
        "set_frontends" | "set_max_bytes" => {
            bound(MAX_LIST_ARG)?;
            gate(caller.controller)
        }
        "set_operators" | "set_local_domains" => {
            bound(MAX_LIST_ARG)?;
            gate(caller.controller)
        }
        // Queries sent as updates go through consensus at the canister's cost. Front-ends may
        // want that for a certified answer; anyone else should send a query.
        "pull" | "pull_many" | "pull_owned" | "pull_outbound" | "changes_since" | "stats" | "posters" | "operators"
        | "http_request" | "version" | "frontends" => {
            bound(MAX_LIST_ARG)?;
            gate(poster)
        }
        _ => Err(format!("no update method {method}")),
    }
}

#[cfg(test)]
mod tests {
    use candid::Encode;

    use super::*;
    use crate::http::tests::{address, key, sign};
    use crate::store::SignedMade;

    const T0: u64 = 1_800_000_000 * 1_000_000_000;

    fn slate(str_extra: &str, signer: u8) -> PostSlate {
        let (alice, bob) = (key(1), key(2));
        let str = format!(
            r#"{{"destination":{{"public_key":"{}","domain":"icpepicbox.btlabs.uk","port":443}},"encrypted_message":"{str_extra}","salt":"01","nonce":"02"}}"#,
            address(&bob)
        );
        PostSlate { from: address(&alice), to: address(&bob), signature: sign(&key(signer), &str), str }
    }

    #[test]
    fn post_needs_a_poster_and_a_valid_slate() {
        let front = Principal::from_slice(&[9; 10]);
        let mut s = State::default();
        s.add_poster(front, &front, true);
        let poster = Caller { who: front, controller: false };
        let stranger = Caller { who: Principal::anonymous(), controller: false };
        let good = Encode!(&slate("00", 1)).unwrap();
        assert!(inspect(&s, "post", &good, &poster, T0).is_ok());
        assert_eq!(inspect(&s, "post", &good, &stranger, T0).unwrap_err(), "Unauthorized.");
        let forged = Encode!(&slate("00", 3)).unwrap();
        assert!(inspect(&s, "post", &forged, &poster, T0).unwrap_err().contains("signature"));
        let big = Encode!(&slate(&"0".repeat(MAX_STR), 1)).unwrap();
        assert_eq!(inspect(&s, "post", &big, &poster, T0).unwrap_err(), "Slate is larger than 131072 bytes.");
        let huge = vec![0; MAX_POST_ARG + 1];
        assert!(inspect(&s, "post", &huge, &poster, T0).unwrap_err().contains("over"));
        assert!(inspect(&s, "post", b"junk", &poster, T0).is_err());
        assert!(inspect(&s, "nope", &good, &poster, T0).is_err());
    }

    #[test]
    fn wallet_signed_methods_are_checked_and_admin_is_gated() {
        let s = State::default();
        let anyone = Caller { who: Principal::from_slice(&[4; 10]), controller: false };
        let bob = key(2);
        let made = SignedMade { address: address(&bob), epicboxmsgid: "icp1".into(), signature: sign(&bob, "icp1") };
        assert!(inspect(&s, "made", &Encode!(&made).unwrap(), &anyone, T0).is_ok());
        let forged = SignedMade { signature: sign(&key(3), "icp1"), ..made };
        assert!(inspect(&s, "made", &Encode!(&forged).unwrap(), &anyone, T0).is_err());
        let claim = format!("epicbox-icp claim {}", anyone.who.to_text());
        let arg = Encode!(&address(&bob), &sign(&bob, &claim)).unwrap();
        assert!(inspect(&s, "claim", &arg, &anyone, T0).is_ok());
        let other = Caller { who: Principal::from_slice(&[5; 10]), controller: false };
        assert!(inspect(&s, "claim", &arg, &other, T0).is_err());
        let p = Encode!(&anyone.who).unwrap();
        assert!(inspect(&s, "add_poster", &p, &anyone, T0).is_err());
        assert!(inspect(&s, "add_poster", &p, &Caller { who: anyone.who, controller: true }, T0).is_ok());
        assert!(inspect(&s, "pull", &p, &anyone, T0).is_err());
    }

    #[test]
    fn https_updates_run_the_post_checks() {
        let s = State::default();
        let anyone = Caller { who: Principal::anonymous(), controller: false };
        let http = |body: &PostSlate, url: &str| {
            let body =
                serde_json::json!({"from": body.from, "to": body.to, "str": body.str, "signature": body.signature});
            let req = HttpRequest {
                method: "POST".into(),
                url: url.into(),
                headers: vec![],
                body: body.to_string().into_bytes(),
            };
            Encode!(&req).unwrap()
        };
        assert!(inspect(&s, "http_request_update", &http(&slate("00", 1), "/v1/post"), &anyone, T0).is_ok());
        assert!(inspect(&s, "http_request_update", &http(&slate("00", 3), "/v1/post"), &anyone, T0).is_err());
        assert!(inspect(&s, "http_request_update", &http(&slate("00", 1), "/v1/nope"), &anyone, T0).is_err());
    }
}
