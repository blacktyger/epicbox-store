//! Update calls per caller, on the heap only: principal → (calls, last call ns). It starts empty
//! on every install and upgrade and writes nothing to stable memory, so it costs one map lookup
//! per update call. `caller_counts` reads it, for controllers and front-ends.

use std::collections::BTreeMap;

use candid::Principal;

/// Distinct callers kept. Calls from other canisters skip `inspect_message`, so any canister
/// can add itself; past this many, new callers count under `OTHERS`.
pub const MAX_CALLERS: usize = 1000;
/// Where callers past `MAX_CALLERS` count: the management canister id, which never calls.
pub const OTHERS: Principal = Principal::management_canister();

#[derive(Default)]
pub struct Callers(BTreeMap<Principal, (u64, u64)>);

impl Callers {
    pub fn record(&mut self, who: Principal, now_ns: u64) {
        let who = if self.0.len() >= MAX_CALLERS && !self.0.contains_key(&who) { OTHERS } else { who };
        let e = self.0.entry(who).or_default();
        e.0 += 1;
        e.1 = now_ns;
    }

    /// Every caller with its calls and the time of its last call, in principal order.
    pub fn list(&self) -> Vec<(Principal, u64, u64)> {
        self.0.iter().map(|(p, (n, at))| (*p, *n, *at)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_each_caller_and_caps_the_list() {
        let mut c = Callers::default();
        let a = Principal::from_slice(&[1]);
        c.record(a, 5);
        c.record(a, 9);
        assert_eq!(c.list(), vec![(a, 2, 9)]);
        for i in 0..MAX_CALLERS as u32 + 10 {
            c.record(Principal::from_slice(&i.to_be_bytes()), 10);
        }
        let list = c.list();
        assert_eq!(list.len(), MAX_CALLERS + 1, "the cap, then one row for the rest");
        assert!(list.contains(&(a, 2, 9)));
        let others = list.iter().find(|r| r.0 == OTHERS).expect("an overflow row");
        assert_eq!(others.1, 11, "the callers past the cap");
    }
}
