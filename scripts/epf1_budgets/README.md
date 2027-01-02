# EPF1 budget measurement

`scripts/epf1_budget_tool.py` measures the deterministic budgets of the Gateway release rows.
It needs Python 3.12 or newer and only its standard library, runs as root on the row's release
VM, and is not part of the release binary. Copy the reviewed tree to the VM: a record names the digests of the
workload list, the setup script, the unit, the drop-ins and the binary.

| Rows | Workload list | VM |
| --- | --- | --- |
| 1, 2 (live) | `live.json` | Local, Air-Gapped |
| 3, 4 (Replay) | `replay.json` | Local, Air-Gapped |
| 5, 6 (deterministic) | `deterministic.json` | Local, Air-Gapped |

For an Air-Gapped row the tool sends every request from inside the service's network namespace.

## Preparing a VM

Install the host as in [Installing on a host](../../apps/piglor-gateway/README.md#installing-on-a-host),
without the Local Fork socket, and copy the reviewed tree to it. `setup-store.sh` adds only what
the workloads need on top of those steps:

1. Do the README's install and first start.
2. `setup-store.sh principal` provisions the Local Principal and the World bodies of the lists. It
   refuses a host that already has a Local Principal, and a store that records one or holds a
   Timeline.
3. Do the README's trust state, erasure bundle and export signing key steps (Provision steps 4,
   5 and 6). The owner signs with the passphrase-encrypted keys of the signing tool those steps
   name. Without the export signing key the serve unit of step 6 does not start.
4. The owner switches the resident keys on and installs `pigloros.gateway-revocation-signer`.
   This store is new and holds nothing, so the keys go on before the Serve step.
5. `setup-store.sh consent` runs `provision-local-principal` again.
6. The owner mounts another disk at `/mnt/keys/gateway`, for `pigloros` alone, and sets the backup
   up there with a recovery key made for the trial: steps 1 to 3 of
   [Setting up the backup and proving it](../../docs/resident-keys-operator-guide.md#setting-up-the-backup-and-proving-it).
7. Do the README's Serve step, which writes the copy, then
   `systemctl stop piglor-gateway.service`.
8. The owner proves the copy: steps 5 and 6 of that section.
9. `setup-store.sh save <directory>` copies the store, without the trust state store. It refuses
   without a copy at the second place and an entered check code. It copies to
   `<directory>.partial` and renames it, so a failed save leaves no `<directory>`.

## The backup of the trial key file

Every measurement and test run on a release host is made with this backup, so the units and host
facts that are approved already name the second place. The shipped erasure drop-ins name
`/mnt/keys/gateway`, and `storage_bytes` doesn't count what is there.

Each restore of the prepared store, by this tool, the parity program and the acceptance run,
removes `resident-keys.v1.copy` there: a copy newer than the restored key file would stop the
start. The Gateway then writes it anew, and a run fails unless it has: a record says
`copy_written`. The mark `resident-keys.v1.place` stays, since the Gateway writes no copy to a
directory without it. A tool removes a copy only if its clear header names a key file that the
database notes, and refuses otherwise.

At the switch to production, `reset_trial_host.py` removes the trial copy with the trial state.
The new store then sets the backup up again with the real recovery key, as
[the guide](../../docs/resident-keys-operator-guide.md#setting-up-the-backup-and-proving-it) says.

**The workloads need recorded consent.** Rooms, exports, Replays and Forks depend on it;
`live.json` and `deterministic.json` start by reading it from the Session.
Step 4 switches the resident keys on and step 5 records the consent; a run fails without either.

The serve unit of the runs also needs
[positive registration](../../apps/piglor-gateway/README.md#positive-registration), which the
shipped units and drop-ins keep off: without it every workload is refused. Each list names the
drop-in of its row in `drop-ins/`. Install it beside the erasure drop-in, after `save`, and remove
it when the runs are done:

```bash
install -o root -g root -m 0644 scripts/epf1_budgets/drop-ins/positive-registration.conf \
  /etc/systemd/system/piglor-gateway.service.d/positive-registration.conf
systemctl daemon-reload
```

On an Air-Gapped VM the file is `drop-ins/air-gapped-positive-registration.conf`, installed under
the same name.

Prepare from a new first start: a store that has run a workload holds its writes. The trust state
store stays, and its README step is skipped when it exists.

## Between phases

`scripts/reset_trial_host.py` removes the state of a measurement VM. Stop the Gateway first. It
shows what it would remove, and removes it only with `--remove`:

```bash
# A new first start under the same trust, which keeps the trust state store and its anchor.
sudo python3 scripts/reset_trial_host.py --fresh-start --remove
# Everything a qualification build left, before the real trust state store is made.
sudo python3 scripts/reset_trial_host.py --trial-release-trust release-trust.toml --remove
```

It refuses unless the state is trial state, so it does not touch a store that was set up for a
person: the host's Local Principal credential is that of `setup-store.sh`, and every grant the
store records names its Principal and actor. A store that records none, or no database, passes only
without a resident key file older than that credential. It also refuses a host whose
`/var/lib/pigloros-owner-store` holds anything. The second form also needs an installed build with a
provisional release table and the trial's own anchor. `--fresh-start --saved-stores` also removes
the stores that `save` made under `/root`, which hold resident key files. Run records stay. Both
forms remove the trial copy at the second place first, and refuse a copy there that the database
doesn't name. They also refuse while `/mnt/keys/gateway` isn't a mount point and the key file has,
or may have, a backup: the trial copy would stay on that disk.

## Qualification build for the release VMs

The first runs on the release VMs use a build with a provisional release table under the owner's
trial keys. On the build computer, from a clean checkout, with the two trial release trust files:

```bash
cargo build -p pos-conformance --locked --example release_table_rows
python3 scripts/make_provisional_table.py \
  --release-trust-local release-trust-local.toml \
  --release-trust-air-gapped release-trust-airgap.toml \
  --row-writer target/debug/examples/release_table_rows \
  --evaluator <evaluator> --notices <notices> --output /var/tmp/trial
python3 scripts/release_build.py build --measurement --table /var/tmp/trial/table \
  --closure /var/tmp/trial/closure --evaluator <evaluator> --notices <notices> \
  --output /var/tmp/trial-release
```

The tool reads the two public anchors and no private key. Every record is marked provisional, so
`make_release_table.py` and `check_release_table_tree.py` without `--measurement` refuse it.

## Before a run

- The VM has no swap, no other service load and the other VM is shut down; nothing else runs on
  the physical host. The tool checks swap; the rest is the operator's to keep.
- The installed serve unit is the shipped one of the row's mode, with exactly the drop-ins the list
  names, and `systemctl daemon-reload` has run since any of these files changed.

## Runs

```bash
sudo python3 scripts/epf1_budget_tool.py run --list scripts/epf1_budgets/live.json --row 1 \
  --prepared /root/prepared-local --records /root/records --replace-store --origin release-host
```

`--origin` says where the run is made and has no default: `release-host` on the row's release VM.
The scheduled CI run passes `ci`. A set of records must have one origin. Final runs must have the
origin of the runs that chose the ceilings.

`--replace-store` allows the tool to replace the contents of `/var/lib/pigloros`, except
`trust-state.db` and its companion files. It refuses while the service runs, and replaces only
trial state: it asks what [the reset](#between-phases) asks, and every Timeline and Event of the
store must also be in the prepared store. A run restores the prepared store again when it ends,
also after a failure, an interrupt or `SIGTERM`, so the next run starts from it; a host where that
fails records a failed run. Every started run writes one record, failed runs included; keep them
all. Exit status: 0 passed, 1 failed, 2 refused
(nothing changed). A failed record keeps every raw value that could still be read; the rest are
null. A row 3 to 6 run that counts no `execution_steps` fails.

During a run the tool keeps a transient unit, `epf1-budget-holder.service`, ordered after the
service, because systemd unloads a stopped unit that nothing refers to and forgets how it exited.

## Scheduled CI runs

The `epf1-budgets` workflow runs every row twice on a hosted runner, weekly and by hand, and is not
a required check. `scripts/epf1_budgets_ci.py` makes a provisional release table under throwaway
keys, the workflow builds the Gateway with it, and the script then installs that build in each mode
and runs this directory's setup script and lists. It then runs the
[release parity program](../epf1_parity/README.md) on the same build.
The runner has no TPM, so the script's `host+tpm2` credentials are bound to the host key there,
through a `systemd-creds` shim on that run's `PATH`; the scripts and real hosts are unchanged.

`scripts/check_epf1_budget_runs.py` fails the run on a failed or missing run, on values that must
be equal and differ, and on a value more than 25 percent above `ci-baseline.json`. To set or move
the baseline, take `proposed-baseline.json` from a run's `epf1-budget-records` artifact, review it
and check it in here as `ci-baseline.json`. A run without that file fails.

These values set no ceiling and are no release evidence: the official runs are on the release VMs.
The release table is made by a [separate command](../../apps/piglor-gateway/README.md#making-the-release-input),
which refuses a ceilings file of CI runs and the artifact rule that marks a provisional record.

## Ceilings and the pass rule

```bash
python3 scripts/epf1_budget_tool.py summarize records/*.json >ceilings.json   # 5 runs per row
python3 scripts/epf1_budget_tool.py summarize --ceilings ceilings.json final/*.json  # 10 per row
```

Give one set of records at a time: a failed record fails its set, and so does a run given twice.
`cpu_fuel` is not measured; its ceiling is the hard cap.

The ceilings file holds the preliminary runs' binary digest and origin and, per row, the digests
of the workload list, setup script, unit and drop-ins and the claimed maxima. A final run must have the same ones; its binary and prepared
store may differ. For rows 5 and 6 it holds `claimed_largest_timeline_events`, the claim that
`deterministic.json` leaves as "set from the preliminary runs", and a final run whose longest
Timeline is above the `event_count` ceiling fails.

Judging prints the rows it judged, the rows that are missing and the judged binary's digest. A
missing row is not judged.

## What the lists count

- `live.json` and `deterministic.json` start with `GET /v1/session`, for the `consent_ref` the
  room needs. It is one of the listed requests: it counts in `output_bytes` and, for rows 1 and 2,
  in `execution_steps`.
- `replay.json` appends four Events to one Timeline, exports the actor's Events and replays that
  Timeline. Its `execution_steps` is the Event count of the Timeline's entry in the export's `EXP1`
  member, and a run fails if that is not the claimed `timeline_events`. The export must be signed,
  so the export signing key of Provision step 6 must be registered, and the rows need an installed
  `replay-v1` profile.
- For the `event_count` ceiling of rows 5 and 6, the largest Timeline claimed is read
  conservatively: the longest Timeline of the stopped store, inherited Events and the host's own
  Timelines included.

## Workload lists

A list names its `setup_script`, `poll_interval_ms`, `timeout_ms` (the limit of each request and
of each polled step), its `claimed_maxima`, each row's `drop_ins` (paths in this repository) and
`variables`, and `steps`.
A step has `id`, `method`, `path`, `headers`, `body` and the expected `status`, and may have:

| Key | Meaning |
| --- | --- |
| `capture` | names a variable for the response value at a JSON pointer |
| `expect` | response values that must match |
| `until` | poll this request until the value at `pointer` is one of `terminal` |
| `for_each_index` | send once per index below the named variable, as `${index}` |
| `ticks` | `fork` or `ensemble`: count the Ticks of the complete members; an ensemble has the claimed `ensemble_forks` |
| `replayed_timeline` | this is a finished Replay of the named Timeline, which has the claimed `timeline_events` |

`${name}` is replaced by a variable; a string that is only a placeholder keeps the value's type.
For rows 3 and 4, the Events folded come from the `EXP1` member among the `for_each_index`
responses. `replayed_timeline` selects the member's entry of each finished Replay, and the run
fails unless the Replay is `complete` and `verified-exact`.
