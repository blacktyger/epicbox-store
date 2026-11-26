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
  - replies stop at 1.5 MiB; the client pulls again for the rest.
- **Ingress filter:** `canister_inspect_message` runs the same checks as the methods and refuses
  a bad call before the canister pays for it.
- **State** lives in stable memory and survives upgrades; see `docs/STORAGE.md`.

### Interfaces

- **Candid** (`epicbox-store.did`):
  - for owners: `post`, `claim`, `pull_owned`, `made_owned`;
  - for wallets with signatures: `pull`, `pull_many`, `made`;
  - for front-ends: `pull_outbound`, `outbound_done`, and `changes_since` (which mailboxes got mail);
  - for operators (and controllers): `add_poster`, `add_local_domain`, and `remove_poster` for the posters that operator added;
  - for controllers only: `remove_poster` for any poster, `set_local_domains`, `set_operators`;
  - `stats`.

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
It needs the [PocketIC server](https://github.com/dfinity/pocketic/releases) 16.1.0 and both
modules:

```sh
cd pocketic
POCKET_IC_BIN=/path/to/pocket-ic EPICBOX_OLD_WASM=/path/to/ad7d370.wasm \
  EPICBOX_NEW_WASM=../target/wasm32-unknown-unknown/release/epicbox_store.wasm \
  cargo test --release -- --nocapture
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
