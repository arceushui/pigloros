# Release acceptance checks

`scripts/epf1_acceptance_tool.py` checks an installed Gateway against its approved record and
runs the negative cases and the clean-room client on it. It reads files and changes the host; it
never reads or makes a private key.

## The approved record

The Gateway does not check an approval record or its own digest. A changed program, unit or host
fact ends the operator's approval, so the operator checks the host before activating it, and
after every change:

```bash
sudo python3 scripts/epf1_acceptance_tool.py check --approved approved-local.json \
  --records /root/acceptance-records
```

Exit status: 0 the host is as approved, 1 it differs (each difference is named; "the first" is
the approved record, "the second" this host), 2 the record could not be used. Each check writes
its result, with the SHA-256 of the approved record, into the records directory.

The record is a JSON object with exactly these members:

| Member | Meaning |
|---|---|
| `format` | `1` |
| `mode` | `local` or `air-gapped`: decides which facts are read |
| `host_sha256` | a SHA-256 of `/etc/machine-id` under the parity program's domain |
| `binary_sha256` | SHA-256 of `/usr/bin/piglor-gateway`; a running Gateway's program is compared with it too |
| `units` | path → SHA-256 of every `piglor-gateway*` unit file and each of its drop-ins |
| `facts` | the facts of `collect_host_facts.py` |

The release table, and with it each dossier and tuple, is compiled into the program, so
`binary_sha256` covers them.

The facts are compared as `collect_host_facts.py compare` compares them: the collector leaves out
what changes on an unchanged host. Two values are recorded and not compared: `collected_at`, the
time of the collection, and the `NTPSynchronized` line of `clock`, which changes with no change of
configuration, after a boot or on an Air-Gapped host without a time source. `Timezone`,
`LocalRTC`, `CanNTP` and `NTP` of the clock are compared. A value that can't be read
matches nothing. In Air-Gapped mode the service must be running, because the network facts are
read from inside its namespace; without it they are reported as unreadable.

`describe --mode local|air-gapped --out FILE` writes this host in the same form. It approves
nothing: the owner reviews it and it becomes part of the approval.

## The negative cases and the client

Prepare the host as for the [parity program](../epf1_parity/README.md#preparing-a-host), with
`scripts/epf1_acceptance/setup-store.sh` in place of its setup script: it adds `consent.revoke`,
`erasure.request` and `erasure.read` to the budget store's operations. Install the Local erasure
and positive-registration drop-ins, stop the Gateway and save the store, then:

```bash
sudo python3 scripts/epf1_acceptance_tool.py run --mode local \
  --approved /root/approved-local.json --prepared /root/acceptance-prepared \
  --successors /root/successors/successors.json --records /root/acceptance-records \
  --replace-store --origin release-host
```

An Air-Gapped host also takes `--closure-other DIR`: a whole bundle closure (it passes
`verify-bundle`) with another manifest than the one the installed profiles name.

**The run replaces and removes the host's state.** It refuses, and changes nothing, unless all of
this holds:

- the state is trial state, as `reset_trial_host.py`, the parity program and the budget runs
  require too: the Local Principal credential is that of the workload lists' setup script, and every
  grant the store records names its Principal and actor. A store that records none passes only
  without a resident key file older than that credential;
- the store has no database and no key file, or every Timeline and Event of it is also in the
  prepared store;
- the second place holds its mark, and a copy there is of a key file that the prepared store's
  database notes;
- there is no trust state store, or its TPS1 is the prepared store's genesis TPS1;
- `check` against the approved record finds no difference. In Air-Gapped mode the run starts the
  service for this and stops it again.

Anything that can't be read or compared refuses. If the Gateway served requests after the store
was saved, save it again.

Each case starts from the prepared store and a trust state provisioned anew from the genesis
TPS1, with the copy at the second place removed. A case whose Gateway serves fails unless it wrote
the copy anew; `copy_written` is `false` for a case that only sees a start refused. **At the end the
program removes the database, the key file, its copy and the trust state store**, once a case has
restored the prepared store. Set all of them up anew before the Gateway is used
again. If a run was killed, `reset_trial_host.py` removes what it left; it keeps the trust state
store on a host with a final release program, so remove that by hand.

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
| `expired-successor` | installed while valid; after its expiry a new action is `409 incompatible-profile` and writes nothing; the exact retry of the accepted action (`201`) is `200` with the same answer |
| `expired-file` | the same file, now expired, is refused by `piglor-gateway-trust-policy-advance.service`; actions are still accepted |
| `revoked-successor` | as after the expiry; after a restart registration is inactive, a new action is `400 unsupported-version` and the exact retry keeps its answer |
| `stale-successor` | after the revocation, the successor without it is refused as stale and the revocation holds |
| `extra-interface` | Air-Gapped: in the network namespace `pigloros-acceptance`, which has a dummy interface, the service fails to start with the predicate's reason |
| `extra-capability` | Air-Gapped: with `CAP_NET_ADMIN` the service fails to start with the predicate's reason |
| `closure-missing` | Air-Gapped: the service registers over a copy of the installed closure; without one member it fails to start and names that member |
| `closure-mismatch` | Air-Gapped: the service registers over a copy of the installed closure; over the other closure it starts, registers nothing, says why and refuses a new action |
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

- Draft bytes, or a mode profile record in place of a release profile:
  `no_draft_or_gmp1_bytes_are_installed`
  (`apps/piglor-gateway/src/installed_profiles/tests.rs`) and the `Error::Draft` build refusal in
  `crates/pos-conformance/tests/release_table_public.rs`.
- Foreign callbacks: `installed_gateway_rejects_same_name_plugin_and_foreign_approver`,
  `gateway_entry_rejects_foreign_approver_and_extra_reducer_without_mutation`,
  `installed_gateway_rejects_transparent_foreign_plugin_before_mutation` and
  `output_binding_rejects_unknown_profile_and_foreign_same_name_plugin`
  (`apps/piglor-gateway/src/lib.rs`), and
  `gateway_catalogue_entry_rejects_a_foreign_product_for_every_evidence`
  (`crates/pos-runtime/src/registry.rs`).

Two more refusals are held by tests, because a run would have to change the host's clock or its
installed profiles:

- A clock behind the trust state's high-water mark:
  `a_verification_compares_the_clock_and_writes_no_mark` and
  `an_operator_advance_follows_the_clock_rule_and_is_audited`
  (`crates/pos-store/src/trust_policy_registry.rs`).
- A Local host never selects `live-air-gapped-v1`:
  `each_mode_installs_the_scope_of_the_same_name` and
  `a_local_deployment_installs_the_rows_of_its_scope`
  (`apps/piglor-gateway/src/installed_profiles/tests.rs`).

Ensembles and the `plugin_versions` of an export are not cases here: the
[parity program](../epf1_parity/README.md)'s lists cover them.

## Scheduled CI run

The `epf1-budgets` workflow runs `describe`, `check` (which must accept the host, and refuse it
by name after a drop-in was added, the program changed or a package was held) and `run` in both
modes on its build
(`scripts/epf1_budgets_ci.py acceptance`), with successors signed by the job's throwaway keys.
Those records have the origin `ci` and are no release evidence.
