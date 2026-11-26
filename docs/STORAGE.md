# Storage

The canister keeps its state in stable memory with `ic-stable-structures` 0.7. Nothing lives
only on the heap, so an upgrade has no `pre_upgrade` step and no size limit from serialising
the whole state at once. The code is in `src/layout.rs` (memory ids and records) and
`src/store.rs` (`State`).

## Memory ids

One `MemoryManager` over the canister's stable memory hands out these virtual memories:

| Id | Name | Key → value | Holds |
|----|------|-------------|-------|
| 0 | `META` | `StableCell<MetaRecord>` | settings, counters, `next_id`, `seq`, `bytes` |
| 1 | `MESSAGES` | `u64` id → `MessageRecord` | messages kept in a mailbox here |
| 2 | `FORWARDS` | `u64` id → `ForwardRecord` | messages waiting to go to another relay |
| 3 | `QUEUE_INDEX` | `QueueKey` (queue, id) → `Stamp` (posted ns, sender key) | each mailbox's messages in order |
| 4 | `QUEUE_SIZES` | queue → `u64` | entries per mailbox in `QUEUE_INDEX` |
| 5 | `OWNERS` | address key → principal | `claim` |
| 6 | `SEEN` | hex digest → (id, at ns) | dedupe of repeated posts |
| 7 | `HTTP_RATE` | sender key → (window start ns, posts) | the hourly HTTPS post limit |
| 8 | `CHANGES` | `u64` seq → `Stamp` (at ns, queue) | change log for `changes_since` |
| 9 | `TOMBSTONES` | reserved | txid → participants, receiver, acknowledged, expiry |
| 10 | `TXLINKS` | reserved | txid → participant keys and remote endpoints |

Ids 9 and 10 are reserved for the mailbox design in epicmail `docs/icp-mailbox.md` §7 and have
no code yet. New maps take the next free id. An id is never reused for a different map.

`MESSAGES` and `FORWARDS` share one id space (`next_id`), so ids stay `icp<n>` and the ids that
`pull_outbound` and `outbound_done` use keep their meaning.

## Records

Every record is a Candid variant with one case per version: `MetaRecord::V1(MetaV1)`,
`MessageRecord::V1(MessageV1)`, `ForwardRecord::V1(ForwardV1)`.

- A new field goes into the current version as an `opt` field. Older bytes decode it as
  `null`, so this needs no migration.
- A change that `opt` cannot express adds a `V2` case. The code reads both cases and writes
  the newest.

`MessageV1`: `queue`, `sender`, `from`, `to`, `str`, `signature`, `posted_ns`, `expires_ns`,
`poster`, and the optional `txid`, `txidsig`, `remote_endpoint` (unset for now).

`ForwardV1`: `peer` (`domain:port`), `kind` (`PostSlate` or `CancelTx`), `frame` (the JSON sent
to the peer), `txid`, `attempts`, `next_at_ns`, `created_ns`, `expires_ns`, `poster`.

The keys `QueueKey` and `Stamp` have their own byte encoding: 8 bytes of big-endian `u64`, then
the UTF-8 text. ic-stable-structures 0.7.2 cannot store tuples that hold a `String`.

`META` holds the small, bounded state: posters, operators, who added each poster, local
domains, counters and sequences. The canister keeps a copy on the heap and writes it back after
each update (`State::save`).

## Migration from the heap version

The heap version (up to ad7d370) wrote its whole state as one Candid blob in `pre_upgrade`.
That blob starts with `DIDL`. `post_upgrade` reads the first four bytes of stable memory:

- `DIDL`: decode the blob as `LegacyState`, then `State::from_legacy` writes it into the
  layout. Messages with a relay become forwards (`attempts` and `next_at_ns` kept,
  `created_ns` = posted, `expires_ns` = posted + 7 days); the rest go into their mailboxes
  through the normal insert, which also fills the change log. Owners, dedupe digests and
  HTTPS rate windows are copied, and the counters too.
- Anything else: open the layout as it is.

`MemoryManager` writes its header over the start of the blob, so the blob can be read once
only. After the first upgrade, later upgrades take the second path.

`post_upgrade` logs `post_upgrade: migrated=<bool> held=<n> instructions=<n>`; read it with
`icp canister logs` after the upgrade.

## `changes_since`

Every message put into a local mailbox bumps `seq` and adds `seq → (at, queue)` to `CHANGES`.
Forwards are not logged: they are not in any mailbox here.

`changes_since(cursor)` is a query for posters and controllers. It reads up to 1,000 entries
after `cursor` and returns the last seq it read and the distinct queues in them. With nothing
after `cursor` it returns the current `seq`. A front-end starts at 0, asks again while the
returned cursor moves, and pulls the named mailboxes. Entries leave the log after the 7-day
retention, the same as the messages they announced.

## Retention and the sweep

A timer runs every 60 seconds and removes, in batches of 500:

- messages and forwards past 7 days (both maps are in id order, which is time order, so the
  sweep reads from the front and stops at the first live entry); each counts in
  `counters.expired`;
- change-log entries past 7 days;
- dedupe digests past 7 days and HTTPS rate windows over an hour old, with a rolling cursor
  so each tick reads only one batch.

Reads skip expired messages that the sweep has not reached yet. The timer calls the canister
itself, so the canister must be stopped while the code changes; `icp canister install --mode upgrade` stops and restarts it.

## Reply size

`pull_many`, `pull_owned`, `pull_outbound` and the HTTPS `/v1/pull` stop adding messages once
a reply reaches 1.5 MiB (`REPLY_BYTES`), below the 2 MiB that a canister reply may hold. A mailbox that
had more answers with what fits; the client pulls again after `made`.
