# epicbox-store

The mailboxes of an Epicbox relay, kept in an Internet Computer canister.

Wallets keep speaking Epicbox. A front-end translates their websocket frames into calls on this
canister; other canisters call it directly; any HTTPS client can use its `/v1/` API. The canister
checks every signature itself, so no front-end can forge a message, read a mailbox without the
owner's signature over a fresh challenge, or acknowledge a message on the owner's behalf.

| | |
|---|---|
| Canister | `m6po5-ayaaa-aaaag-azikq-cai` (subnet `lspz2-…`) |
| Front-end | `wss://icpepicbox.btlabs.uk` (Epicbox 3.0.0) |
| HTTPS | `https://m6po5-ayaaa-aaaag-azikq-cai.raw.icp0.io/v1/info` |

## What it does

- **Posts** are Epicbox `PostSlate`s, unchanged. A post is accepted when `signature` verifies over
  `str` for the key in `from`. It goes to the mailbox of the key in `str.destination.public_key`.
- **Routing:** a post whose `str.destination` domain is one this store answers for
  (`set_local_domains`) is kept. Any other is queued for a front-end to forward to that relay.
- **Reading** needs the mailbox key's signature over a challenge
  (`ebh-<unix seconds>-<random hex>`, at most 20 minutes old), or ownership. A canister claims an
  address once, by a signature over `epicbox-icp claim <its principal>`, and then reads and
  acknowledges as its owner.
- **Acknowledging** is signed over the message id, as Epicbox `Made` is.
- **Retention and limits:**
  - messages wait at most 7 days;
  - at most 200 pending per mailbox, and 20 per sender per mailbox;
  - a post that arrives twice is kept once;
  - posts over HTTPS are limited per sender key, and only reach this store's own domains;
  - the store holds at most 1 GiB of `str`, messages and forwards together (`set_max_bytes`);
    past that a post is refused with `Relay storage is full; try again later.`;
  - replies stop at 1.5 MiB; the client pulls again for the rest.
- **Ingress filter:** `canister_inspect_message` runs the same checks as the methods and refuses
  a bad call before the canister pays for it.
- **State** lives in stable memory and survives upgrades; see `docs/STORAGE.md`.

### Interfaces

- **Candid** (`epicbox-store.did`):
  - for owners: `post`, `claim`, `pull_owned`, `made_owned`;
  - for wallets with signatures: `pull`, `pull_many`, `made`;
  - for front-ends: `pull_outbound`, `outbound_done`, and `changes_since` (which mailboxes got mail);
  - the front-end API (`fe_*`, below);
  - for operators (and controllers): `add_poster`, `add_local_domain`, and `remove_poster` for the posters that operator added;
  - for controllers only: `remove_poster` for any poster, `set_local_domains`, `set_operators`,
    `set_frontends`, `set_max_bytes`;
  - `stats`, `version` (canister, epicmail-core and front-end API versions), `frontends`;
  - for controllers and front-ends: `caller_counts`, the update calls per caller since the last
    install or upgrade (caller, calls, last call ns). It lives on the heap and writes nothing to
    stable memory; past 1000 callers, new ones count under `aaaaa-aa`. Queries that another
    canister calls run replicated but keep no state, so they do not show here.

  `post` is open to approved front-ends and canisters (`posters`).
- **HTTPS**, `epicbox-https/0.1`, on the raw gateway domain:

  | Request | Purpose |
  |---|---|
  | `GET /v1/info` | what the store accepts |
  | `POST /v1/post` | a `PostSlate` |
  | `POST /v1/pull` | `{mailboxes: [{address, challenge, signature}], limit}` |
  | `POST /v1/made` | `{address, acks: [{id, signature}]}` |
  | `GET /stats` | counters |

  Reads are not certified; every message carries its sender's signature, which the client checks.

### Front-end API

Epicmail's `IcpStore` keeps its mailboxes here through the `fe_*` methods (api_version 1, types
as in epicmail `docs/icp-frontend.did`). Only the principals in `frontends` may call them;
anyone else gets `Unauthorized.`, at ingress for updates and inside the method for queries.
The front-end has checked the wallet's frame and does the routing; the canister checks every
signature again with the rules in `epicmail-core`.

| Method | Purpose |
|---|---|
| `fe_put` | store a message: `Stored`, `Duplicate`, `QueueFull`, `SenderCapped`, `Cancelled`, `NotParticipant` or `Refused` with the core's refusal text |
| `fe_put_forward` | queue a `PostSlate` or `CancelTx` frame for another relay, once per peer and frame |
| `fe_snapshot`, `fe_changes` | the waiting messages without bodies, then the change log from that `seq`; `Gap` when the log no longer reaches back |
| `fe_fetch` | bodies by id |
| `fe_ack` | remove messages, with the other waiting messages of the same transaction in that mailbox |
| `fe_forward_peers_due`, `fe_forwards_due`, `fe_forward_results` | forward delivery: who is due, what to send, how it went |
| `fe_tx_info`, `fe_cancel`, `fe_pending_cancels`, `fe_ack_cancel` | transaction links and cancellation; `fe_cancel` removes the messages, writes the tombstone and queues the forwards in one call |
| `fe_use_challenge` | marks a `/v1` proof used, once |
| `fe_stats`, `fe_unanswered` | counts for monitoring |

Caps are the canister's own: 200 per mailbox, 20 per sender per mailbox, 50,000 messages, 7 days,
and the byte cap. Messages posted through the older methods show in the same snapshot and change
log. See `docs/STORAGE.md`.

### Cycles

Measured under PocketIC (application subnet, 13 nodes) at commit 6b79e4d. Each figure includes
the ingress fee for the argument.

| Call | Cycles |
|---|---|
| `fe_put`, local, 3 KiB | 27.4 M |
| `fe_ack`, one id | 9.6 M |
| `fe_cancel`, two mailboxes, one forward | 29.3 M |
| `post`, 2 KiB | 25.4 M |

Counting the call in `caller_counts` adds about 3 k cycles to each update.

Idle, with no calls, an empty store burns 124 M cycles an hour (3.0 B a day): the hourly sweep
and the storage of 116 MB of memory. Each stable map takes an 8 MiB bucket even when empty, so
the front-end's ten indexes share one map (`docs/STORAGE.md`); the API adds 4 maps in all.
Before the API (a40b210) the figure was 2.4 B a day for 81 MB; with the one-minute sweep of
838a33d it was 27 B a day.

## Build it yourself

The build is reproducible on Linux. The same source gives the same bytes in any directory and on any
machine. The toolchain is pinned in `rust-toolchain.toml` (Rust 1.100.0, `wasm32-unknown-unknown`),
the dependencies in `Cargo.lock`, and `build.sh` rewrites local paths to fixed names.

```sh
# rustup installs the pinned toolchain and target on first use
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
git clone https://github.com/blacktyger/epicbox-store && cd epicbox-store
git checkout <commit>
./build.sh
```

`build.sh` prints the SHA-256 of `target/wasm32-unknown-unknown/release/epicbox_store.wasm`.

## Check what is running

A canister's module hash is the SHA-256 of the Wasm installed in it:

```sh
curl -s https://ic-api.internetcomputer.org/api/v3/canisters/m6po5-ayaaa-aaaag-azikq-cai \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["module_hash"], d["controllers"])'
```

If it equals the hash `build.sh` printed for a commit, that commit is what runs. Each deployment
lists its commit and hash in `DEPLOYMENTS.md`.

## Tests

```sh
cargo test
```

`pocketic/` holds an upgrade test from the heap version (ad7d370) to this one, in its own crate.
`pocketic/tests/frontend.rs` tests each front-end method, the upgrade from the stable-memory
version (9d9f796), and prints the cycle figures above. It needs the
[PocketIC server](https://github.com/dfinity/pocketic/releases) 16.1.0 and the modules:

```sh
cd pocketic
POCKET_IC_BIN=/path/to/pocket-ic EPICBOX_OLD_WASM=/path/to/ad7d370.wasm \
  EPICBOX_NEW_WASM=../target/wasm32-unknown-unknown/release/epicbox_store.wasm \
  cargo test --release --test upgrade -- --nocapture
POCKET_IC_BIN=/path/to/pocket-ic EPICBOX_STABLE_WASM=/path/to/9d9f796.wasm \
  EPICBOX_NEW_WASM=../target/wasm32-unknown-unknown/release/epicbox_store.wasm \
  EPICBOX_IDLE_WASMS=a40b210=/path/to/a40b210.wasm \
  cargo test --test frontend -- --nocapture
```

The tests include a message signed and encrypted by epic-wallet's own code, and the Epicbox address
vectors from LEPIC (`testdata/epicbox/`), so signature and address checks are proven against what
wallets produce.

## Upgrades

`icp canister install --mode upgrade` (and `icp deploy`) stop a running canister, install, and
start it again, even when the install fails. Keep that stop: the sweep timer makes calls to the
canister itself, and a stopped canister has none open while the code changes.

An install is refused unless the canister holds enough cycles for it: on 2026-11-26 that was
about 390 B, with 83 MB of memory. Check `Cycles:` in `icp canister status` and top up first.
A snapshot counts as memory: with one of 75 MiB beside 83 MB of state, the install needed about
460 B, 23 B more than the 437 B the canister held.

```sh
icp canister install m6po5-ayaaa-aaaag-azikq-cai -e ic --mode upgrade \
  --wasm target/wasm32-unknown-unknown/release/epicbox_store.wasm
```

## Control

While the store is young it has two controllers, both BT Labs keys. The plan is a multi-approval controller,
under which no upgrade happens without both parties' approval, and frozen code (no controller) once
it has stopped changing. The controllers are always visible with the command above.

Routine settings (adding a poster or a local domain, and removing a poster the operator itself added)
are open to `operators`, so they do not need the approvals. Posters that exist already, or that a
controller added, can only be removed by a controller. Replacing the domain list and changing the operators
stay with the controllers.

## Licence

Apache-2.0, see `LICENSE`. The test vectors in `testdata/epicbox/` come from
[LEPIC](https://github.com/BTLabsUK/lepic) (Apache-2.0).
