# ADR-110 E15 cache audit: SQLite EventStore adapter

This records the audit that ADR-110 E15 requires before subject-encryption
activation (Redmine #1619): every in-memory cache in the SQLite EventStore
adapter is safe with a second concurrent writer, or is invalidated at the start
of each transaction. E15 names the head and sequence, the registry snapshot,
dedup state, consent sessions and erasure state.

Audited source: `origin/main` `b2dc52f76` plus the change that adds this file.
Paths are relative to the repository root. Line numbers are those of this
change. A bare line number such as `:123` refers to
`crates/pos-store/src/sqlite.rs`.

## Result

Stale reads across a transaction boundary were found and fixed. Each of these
checked something before it took the writer lock and did not check it again:

| Path | What could be stale |
|---|---|
| `append_committed` | Head, chain hash, erasure data version |
| Geographic admissions (`admit`, `admit_geo_location`) | Erasure data version |
| `create_timeline_with_meta` | Parent head, duplicate id, erasure data version |
| `delete_timeline` | Geographic concealment, erasure data version |
| `pair_owntracks_enrollment` | That the Timeline exists |
| Recipient export recovery, identifier reservation and publication | Erasure data version |
| Fork admission | The containment gate's answer |
| Classified Fork append | Fork session state, erasure data version |
| `ErasureExecutionHostV1` | Fence readiness stayed recorded while a re-install left the host closed |

One item is not closed by code and relies on deployment: see `HostTimelinesV1`
under "Callers that wrap the adapter".

## Writers

| Writer | How it opens the store | Overlap with another writer |
|---|---|---|
| Owner process | `QualifiedSqliteStoreV1` | Excluded per operation |
| Gateway, profile composition | `QualifiedHostStoreV1` over `QualifiedSqliteStoreV1` | Excluded per operation |
| Offline commands and the unqualified Gateway | `SqliteStore::open` | Possible |

Every qualified operation takes an exclusive cross-process `flock` interlock and
keeps it for the whole operation or span
(`crates/pos-store/src/sqlite/owner_store_binding.rs:333`, `crates/pos-store/src/sqlite/owner_store_binding.rs:396`;
`crates/pos-store/src/owner_store_interlock.rs`). So the owner and the profile
Gateway never commit inside each other's operation. What can go stale between
them is only what a process keeps *between* operations. A plain
`SqliteStore` takes no interlock, so the tables below do not rely on it.

## Adapter state (`SqliteStore`, `crates/pos-store/src/sqlite.rs:337`)

| State | Holds | Who can change the underlying data | Why safe |
|---|---|---|---|
| `conn` (`:338`), SQLite page cache | Database pages | Any writer | SQLite checks the file change counter or WAL index when each transaction starts and drops stale pages. |
| Prepared statement cache (`:2299`, capacity 128) | Compiled SQL, no rows | Schema changes by any writer | SQLite prepares a statement again after a schema change. |
| `writer_reservation_connection` (`:342`) | Second connection of a read-only handle | — | Holds no rows. It takes `BEGIN IMMEDIATE` to stop other writers. |
| `hasher` (`:343`), `clock` (`:344`) | Code, system time | — | No store data. |
| `consent_permits` (`:345`) | The bound Gateway or owner consent capability | No writer; it is process-local | It is not store data. The lease generation it depends on is read inside each guarded transaction (`crates/pos-store/src/sqlite/gateway_consent_lease.rs`, `require_current_consent_lease_generation`). |
| `erasure_gate` (`:346`), `erasure_gate_bound` (`:349`) | Host-supplied containment gate | The host in this process | The gate is used only with the two values below. |
| `erasure_inventory_data_version` (`:351`) | `PRAGMA data_version` at the last complete inventory | Any other connection's commit moves the current value | Compared with the current value before each protected operation, after each fenced read, and again under the writer lock by every write path that consults the gate or appends an Event through a gate-bound handle (`:4319`). A moved value refuses. Over a `QualifiedHostStoreV1` the host reinstalls the inventory before its next sender (`crates/pos-runtime/src/erasure_host/inventory_currency.rs`). Over a plain `SqliteStore`, `inventory_baseline_moved` returns `Ok(false)`: the host reinstalls only when a protected-effect interval finds the baseline stale, and other operations keep refusing until then. |
| `erasure_inventory_generation` (`:353`) | Generation of that inventory | As above | Compared with the gate in the same check. Cleared after a topology change by this handle. |
| `erasure_topology_requires_permit` (`:355`), `erasure_topology_store_binding` (`:357`) | What the bound gate requires | The host in this process | Not store data. |
| `authority_persistence_binding` (`:358`) | Host-issued adapter identity | — | Not store data. Authority records are read per operation. |
| `fork_admission_authority_enabled` (`:360`) | Whether the clock may be a Fork-authority clock | — | Constructor choice. |
| `fork_admission_authority_runtime` (`:362`) | Challenges, session identity, host record, last authority time | Another process can write the host record and time | `host` and `last_authority_wall_time` are reread inside an immediate transaction before every authority step (`:12030`). Session checks reread the durable state and add only this handle's session identity; the classified append does so under the writer lock. The delivery journal checks the session before its write, which is enough because the host record is written once and never rewritten (`:1669`). Challenges and session identity belong to this handle. |
| `counterfactual_write_in_doubt` (`:367`) | This handle's own unsettled transaction | No other writer | Settled from the connection's autocommit state. |
| `composition_fallback_poisoned` (`:370`), `plugin_trust_poisoned` (`:375`) | A failed durability restore on this handle | No other writer | Only refuses; reopening clears it. Registry rows are read per call. |
| `recipient_custody` (`:379`) | Claim-checked custody directory handles | Another process can add keys | It holds directory descriptors, not rows. Key inventory and claims are read per operation inside transactions. |
| `destruction_transaction_hook` (`:381`) | Test-only pause | — | Not in production builds. |
| `mode_binding_epoch` (`:385`) | Gateway mode-binding epoch at attach | Mode migration or profile rotation | Compared with the stored epoch inside every Event write transaction. A moved epoch refuses `ModeBindingStale`. |

## E15's named items

| Item | Finding |
|---|---|
| Head and sequence | Not held by the handle. Append paths read `head_seq` and `chain_head` inside `BEGIN IMMEDIATE` (`:4406`, `:4441`, `:4054`). `append_committed` did not: **fixed** (`:6121`, `:6188`). |
| Registry snapshot | Not held by the handle. Signing and decryption paths load it inside their transaction (`:15273`). Callers may hold a copy: `save_key_registry` accepts it only if it is a valid replacement of the stored registry, read in the same transaction (`:5821`), and signing paths require equality with the stored one. |
| Dedup state | Not held. `append_identities`, pipeline receipts, subject-append receipts and geographic dedup rows are read inside the write transaction. |
| Consent sessions | Not held by the adapter (see `consent_permits`). The Gateway's `ConsentAuthority` sessions are below. |
| Erasure state | The data version and generation above. Fence rows are read per operation. |

## Wrappers and other in-memory state in `pos-store`

| State | Why safe |
|---|---|
| `QualifiedSqliteStoreV1`, `NativeOwnerV1` (`crates/pos-store/src/sqlite/owner_store_binding.rs:127`, `crates/pos-store/src/sqlite/owner_store_binding.rs:136`) | Retain the connection and the file witnesses. Witnesses are rechecked under the interlock. |
| `QualifiedHostStoreV1`, `ViewStateV1` (`crates/pos-store/src/sqlite/qualified_host_store.rs:81`, `crates/pos-store/src/sqlite/qualified_host_store.rs:94`) | Open span, its kind and the last refusal. A span holds the interlock, so no commit by the other qualified writer can happen inside it. |
| `RefusalScheduleV1` (`crates/pos-store/src/sqlite/qualified_host_store.rs:105`) | Refusal injection for tests. |
| `SubjectKeyringV1` (`crates/pos-store/src/subject_data_consumer.rs:113`) | Unlocked roots and nonce high-water marks. The owner write reads the registry, then requires the same registry inside the append transaction; reads authorize the root digest against the registry read in their transaction, so a destroyed or rotated key is refused. The durable nonce ledger, not the high-water mark, assigns counters. |
| `HeldRegistryV1` (`crates/pos-store/src/sqlite/owner_subject_field_read.rs:276`) | Registry copy that lives inside one guarded write transaction. |
| `VolatileSubjectNonceLedgerV1` (`crates/pos-store/src/subject_data_consumer.rs:277`) | Never durable and independent of the store. Not a production reservation port. |
| `DurableSubjectNonceReservationV1` (`crates/pos-store/src/subject_nonce_reservation.rs:71`) | Holds the storage port, not ledger bytes; each reservation reads them again. |
| `GatewayConsentLeaseV1`, `OwnerStoreModeLockV1`, `OwnerStorePreScreenV1` | Held locks and file identity. |
| `OwnerStoreAdmissionV1`, `OwnerStoreContextV1`, `CLAIMED`, `RETIREMENT_SLOT` (`crates/pos-store/src/owner_store_binding.rs:51`, `crates/pos-store/src/owner_store_composition.rs:78`) | Process-local admission and lifetime bookkeeping. |
| `ISSUED_AUTHORITY_ENTROPY` (`crates/pos-store/src/fork_admission_authority.rs:39`) | Values already issued by this process. |
| `RecipientKeyOwnerV1` (`crates/pos-store/src/sqlite/recipient_owner.rs:537`) | Directory handle and identity. |
| `DeploymentTrustPolicyRegistryV1` (`crates/pos-store/src/trust_policy_registry.rs:183`) | Its own database file: release anchor, path and inode. The trusted state is read and advanced inside an immediate transaction. |
| `SqliteTrustedClockAuthorityV1` (`crates/pos-store/src/trusted_clock/sqlite.rs:157`) | Two connections, no rows. |
| Schema validation at open | The handle assumes the schema it validated. Store writers only add missing objects. |

`MemoryStore` and `MemoryTrustedClockAuthorityV1` cannot be shared between
processes and are out of scope.

## Callers that wrap the adapter

| State | Why safe |
|---|---|
| `ConsentAuthority` sessions (`crates/pos-core/src/consent.rs:697`) | The owner process can only add grants. A revocation needs the Gateway permit and lease. A missing new grant refuses access; history is read from the store inside a fenced snapshot. |
| `GatewayAuthorization` pinned authority and consents (`apps/piglor-gateway/src/authorization.rs:845`) | Each decision first calls `current_fence`, whose `bring_current` reads the stored chains and consent head and recomposes the pin when the store is ahead (`apps/piglor-gateway/src/operation.rs:565`). A failed read decides as stale. The commit fence that follows is process-local; authority revocations are written only by the Gateway itself, and the store composes the persisted chain again at action admission. |
| `ErasureContainmentGateV1`, `ErasureGateStateV1` (`crates/pos-core/src/erasure.rs:445`): verified inventory, scopes, states, blocked and frozen Timelines | Installed only from a verified inventory. The store refuses when its data version or the gate's generation differs from the installed one, so a state another writer made stale allows nothing. |
| `ErasureExecutionHostV1` inventory and state (`crates/pos-runtime/src/erasure_host.rs:2116`) | Reinstalled as described for `erasure_inventory_data_version`. |
| `ErasureExecutionHostV1` fence readiness (`crates/pos-runtime/src/erasure_host.rs:2119`) | Cleared whenever the inventory is dropped, so it is set only for an installed inventory. |
| `ErasureCommandSenderV1` recipient publications (`crates/pos-runtime/src/erasure_host.rs:4144`, `crates/pos-runtime/src/erasure_host/local_owner/recipient_export.rs`) | Lives as long as one sender. It only maps an erasure target, derived from the export id and owner, to that export. A miss falls back to the indexed lookup, and a hit is acted on by a store call that reads the current state in its transaction. |
| `AuthorizationCacheV1` (`crates/pos-runtime/src/erasure_host.rs:2111`) | A hit is returned only after a fresh evaluation inside the current host fence. No deployable application calls it. |
| `HostTimelinesV1` in the Gateway's `ExecutorControl` (`apps/piglor-gateway/src/executor.rs:1148`, `apps/piglor-gateway/src/host_timelines.rs`) | Read once when the executor takes the host. The only value that can change is the write-once erasure store identity, written by `provision-local-erasure`. That command takes the shared mode lock, so the code does not stop it while `serve` runs; only its systemd unit's `Conflicts=piglor-gateway.service` does (`deploy/systemd/piglor-gateway-local-erasure-provision.service`). |

## Reads before the write transaction

Some paths still check before they take the writer lock. Each check is either
repeated under the lock or covered by the data-version check there: a
gate-bound handle refuses after any other connection's commit, and a handle
with no gate bound refuses appends.

| Check | Read before the transaction | Under the writer lock |
|---|---|---|
| Append paths | Whether the Timeline holds geographic evidence | Data version |
| Geographic admission | Enrollment fence | Fence read again, and data version |
| Recipient export publication | Parent logical head | Head compared again, and data version |
| Owner subject write | Key registry | Registry compared again |

`create_timeline` reads nothing before its single insert.

## Evidence

| Claim | Test |
|---|---|
| Each fixed store path notices a commit made between its check and its write | `crates/pos-store/src/sqlite/tests/second_writer.rs`; `recipient_publication_is_refused_after_a_second_writers_commit`, `recipient_export_reservation_is_refused_after_a_second_writers_commit` and `recipient_export_pre_authorization_is_refused_with_a_stale_inventory` (`crates/pos-store/src/sqlite/recipient_owner.rs`) |
| A closed host records no fence readiness | `a_reinstall_refused_as_busy_leaves_the_host_closed_until_the_next_sender` |
| `append_committed` reads the head under the writer lock | `append_committed_reads_the_head_under_the_writer_lock` (`crates/pos-store/src/sqlite.rs`) |
| Head, sequence, batch append, retry identities, registry and erasure baseline across two handles | `crates/pos-store/tests/second_writer_public.rs` |
| A second process's commit on an installed store is observed by the host | `crates/pos-runtime/src/erasure_host/qualified_store/tests/second_writer.rs` |
| Moved inventory baseline is reinstalled | `crates/pos-runtime/src/erasure_host/tests/inventory_currency.rs` |
| Stale mode-binding epoch commits nothing | `a_stale_mode_binding_epoch_commits_no_admitted_batch` (`crates/pos-store/src/sqlite/pipeline_admission.rs`) |
| Cross-process interlock and lease refusals | `crates/pos-store/tests/owner_store_two_process_public.rs` |

The injected commits run on stores that are not installed: a second connection
holds the writer lock and commits from the store's busy handler. On an installed
store the interlock forbids this.
