# Release acceptance checks

`scripts/epf1_acceptance_tool.py` checks an installed Gateway against its approved record and
runs the negative cases and the clean-room client on it. It reads files and changes the host; it
never reads or makes a private key.

## The approved record

The Gateway does not check an approval record or its own digest. A changed program, unit or host
fact ends the operator's approval, so the operator checks the host before activating it, and
after every change:

```bash
sudo python3 scripts/epf1_acceptance_tool.py check --approved approved-local.json
```

Exit status: 0 the host is as approved, 1 it differs (each difference is named), 2 the record
could not be used.

The record is a JSON object with exactly these members:

| Member | Meaning |
|---|---|
| `format` | `1` |
| `mode` | `local` or `air-gapped`: decides which facts are read |
| `host_sha256` | a SHA-256 of `/etc/machine-id` under the parity program's domain |
| `binary_sha256` | SHA-256 of `/usr/bin/piglor-gateway`; a running Gateway's program is compared with it too |
| `units` | path → SHA-256 of every `piglor-gateway*` unit file and each of its drop-ins |
| `facts` | the facts of `collect_host_facts.py` that stay the same from one read to the next |

The release table, and with it each dossier and tuple, is compiled into the program, so
`binary_sha256` covers them.

Of the collected facts, `collected_at`, `clock`, `unit`, `unit_sha256`, `unit_properties` and
`gateway_sha256` are left out (units and program are compared by their own digests), `swap`
keeps each area's name, type and size, and of the Air-Gapped network files only the interfaces
that `dev`, `route`, `ipv6_route` and `if_inet6` name are kept. In Air-Gapped mode the service
must be running, because those files are read from inside its namespace; without it they are
reported as unreadable.

`describe --mode local|air-gapped --out FILE` writes this host in the same form. It approves
nothing: the owner reviews it and it becomes part of the approval.

## The negative cases and the client

Prepare the host as for the [parity program](../epf1_parity/README.md#preparing-a-host), with
`scripts/epf1_acceptance/setup-store.sh` in place of its setup script: it adds `consent.revoke`,
`erasure.request` and `erasure.read` to the budget store's operations. Install the Local erasure
and positive-registration drop-ins, then:

```bash
sudo python3 scripts/epf1_acceptance_tool.py run --mode local \
  --prepared /root/acceptance-prepared --successors /root/successors/successors.json \
  --records /root/acceptance-records --replace-store --origin release-host
```

An Air-Gapped host also takes `--closure-other DIR`: a whole bundle closure (it passes
`verify-bundle`) with another manifest than the one the installed profiles name.

Each case starts from the prepared store and a trust state provisioned anew from the genesis
TPS1. **At the end the program removes the database, the key file and the trust state store.**
Set all of them up anew before the Gateway is used again.

### The successor files

They are signed elsewhere, each as a direct successor of the host's genesis TPS1 with epoch 2,
and are inputs:

```json
{"format": 1,
 "revoked": {"file": "revoked.tps1"},
 "stale": {"file": "stale.tps1"},
 "expired": {"file": "expired.tps1", "valid_through": "2027-01-04T10:30:00Z"}}
```

Paths are relative to this file. `revoked.tps1` revokes the BLAKE3 of the mode's `live-*.epf1`
(`--revoked-artifact`). `stale.tps1` revokes nothing. `expired.tps1` is short-lived: at the
start of the run it must still be valid and become unusable within an hour, so sign it just
before the run. An Air-Gapped host refuses a TPS1 from 86,400 s before its expiry, so there
`valid_through` lies that much later. The clock is never changed.

### What is observed

| Case | Observation |
|---|---|
| `expired-successor` | installed while valid; after its expiry a new action is `409 incompatible-profile` and writes nothing; the exact retry of the accepted action keeps its answer |
| `expired-file` | the same file, now expired, is refused by `piglor-gateway-trust-policy-advance.service`; actions are still accepted |
| `revoked-successor` | as after the expiry; after a restart registration is inactive, a new action is `400 unsupported-version` and the exact retry keeps its answer |
| `stale-successor` | after the revocation, the successor without it is refused as stale and the revocation holds |
| `extra-interface`, `extra-capability` | Air-Gapped: the service fails to start with the predicate's reason |
| `closure-missing` | Air-Gapped: the service fails to start over a closure that lacks a member |
| `closure-mismatch` | Air-Gapped: the service starts over the other closure, registers nothing and refuses a new action |
| `client` | the clean-room client, as its own process run by `nobody`: an export of one action and its Replay (`verified-exact`), then `golden-path` to its erasure; in Air-Gapped mode inside the service's network namespace |

"Writes nothing" means that the store holds as many Events and Timelines as before. The closure
cases serve a copy in `/run/pigloros-acceptance` through a drop-in that is removed again; the
installed closure is not touched.

A record holds the statuses, problem codes, verdicts, step names and exit codes, and the
Gateway's own status lines from the journal. It holds no answer body, payload, identifier of a
resource or credential.

## Refusals that the release program cannot be given

A Draft profile and a foreign callback cannot be put into a built release program, so no case
runs them on a host. These tests hold them:

- Draft or GMP1 bytes: `no_draft_or_gmp1_bytes_are_installed`
  (`apps/piglor-gateway/src/installed_profiles/tests.rs`) and the `Error::Draft` build refusal in
  `crates/pos-conformance/tests/release_table_public.rs`.
- Foreign callbacks: `installed_gateway_rejects_same_name_plugin_and_foreign_approver`,
  `gateway_entry_rejects_foreign_approver_and_extra_reducer_without_mutation`,
  `installed_gateway_rejects_transparent_foreign_plugin_before_mutation` and
  `output_binding_rejects_unknown_profile_and_foreign_same_name_plugin`
  (`apps/piglor-gateway/src/lib.rs`), and
  `gateway_catalogue_entry_rejects_a_foreign_product_for_every_evidence`
  (`crates/pos-runtime/src/registry.rs`).

## Scheduled CI run

The `epf1-budgets` workflow runs `describe`, `check` (which must accept the host, and refuse it
by name after a drop-in was added) and `run` in both modes on its build
(`scripts/epf1_budgets_ci.py acceptance`), with successors signed by the job's throwaway keys.
Those records have the origin `ci` and are no release evidence.
