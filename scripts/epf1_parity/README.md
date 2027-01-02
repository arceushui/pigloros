# Release parity program

`scripts/epf1_parity_tool.py` sends three request lists to an installed Gateway through its
public HTTP API and judges the answers. Its results on the final release binary, on both release
hosts, are the parity evidence of the release approval; they are not in the binary or its
dossiers. It needs Python 3.12 or newer and only its standard library, runs as root on the host
and is not part of the release binary.

| List | Rows | What it does and requires |
| --- | --- | --- |
| `fork.json` | 5, 6 | One Fork and one ensemble with an adversarial condition, 3 Ticks each. Their content must equal `expected.json`. |
| `replay.json` | 3, 4 | One export whose records name the World Plugin, and one `replay-v1` Replay of it that ends `complete`, `verified-exact` and `exact`. |
| `erasure.json` | 3, 4 | An export and a finished Replay, then the erasure of the person's data. |

Each Fork, ensemble and Replay must report the digest of the row's EPF1.

## What is judged

**Forks and ensembles.** The Gateway returns no verdict for them. The program compares, per Tick,
each recomputed Event's type, schema version, entity, order and payload bytes, and each member's
state, last committed Tick and failure, and `replay_claim`. Equal content is recorded as
`VerifiedExact`, any other as `Diverged`. A Fork or an ensemble that does not end
`complete` fails its step and records no verdict. A Tick is one group of the three area Events in list
order. The schema versions are read from a copy of the store after the stop, because
`listEvents` does not state them. The program attests no trust, revocation or closure.

**Replay.** Every member of the export is read, and every record in its `EXP1` member must have a
`plugin_versions` list that names the World Plugin, `world`: ADR-142 Amendment 2 section 12 asks
that "an export made by the deployed binary has a `plugin_versions` list that isn't empty and
names the World Plugin, and its Replay is `verified-exact`".

**Erasure.** In this order, and any other answer fails:

1. The export's members hold the Timeline's payloads, so that a later search for them means
   something.
2. `requestErasure` is `202`. `getErasure` reaches `partial-failure` with a positive
   `client-cache-signal` acknowledgement.
3. `getReplay` of the finished Replay is `410 deleted`.
4. `createReplay` with the old manifest digest is `404 not-found-or-unavailable`.
5. The export is read again, every member too: a member is `200` or `403 deleted`.
6. `createReplay` with the new manifest digest is `409 artifact-missing`.

No answer from step 2 on may hold an erased payload, as bytes, hex or JSON.

In every list a request answered with a retryable `429`, `503` or `504` is sent again, after its
`Retry-After` if it has one, within the list's `timeout_ms`. It is never a refusal.

## Expected content

`expected.json` is not recorded from a run. It follows from the area rules of the
[Gateway contract](../../contracts/gateway/v1/README.md#society-areas):

- `signal_a` is set to 250,000 (ordinary) or -750,000 (adversarial) from the first Fork Tick,
  area B is half of A's value of the Tick before and area C three quarters of B's. That gives
  (0.25, 0, 0), (0.25, 0.125, 0), (0.25, 0.125, 0.09375), and for the adversarial member
  (-0.75, 0, 0), (-0.75, -0.375, 0), (-0.75, -0.375, -0.28125).
- A payload is the canonical CBOR of `{dimension, value, subject: null, object: null}`; every
  value fits a half float. The entity is the room's `society` participant and the schema version
  is 1.
- The cut Tick is 1, one simulated action, so a 3-Tick run ends at Tick 4 with no failure and the
  claim `exact`.

`scripts/test_epf1_parity_tool.py` computes this again with its own encoder and holds the
ordinary Fork to the committed `events-counterfactual-fork.json`, which the Gateway's own test
serves, and to the engine case `apps/pos-experiment/tests/fork_parity/ordinary.json`.

## Preparing a host

Prepare as for the [budget runs](../epf1_budgets/README.md#preparing-a-vm), from a new first
start, with `scripts/epf1_parity/setup-store.sh` in place of the budget `setup-store.sh`. It is
that script with the `erasure.request` and `erasure.read` operations added; the budget store's
grants stay as they are. The store has
[the backup of the trial key file](../epf1_budgets/README.md#the-backup-of-the-trial-key-file), as
there. Give a cloned VM its own machine ID before preparing it, or `judge`
refuses the pair. Save to a directory of its own, then install the positive-registration
drop-in of the host's mode beside the Local erasure drop-in, as for the budget runs.

Copy the reviewed tree and the release table input, whose EPF1 files give the digests, to the
host.

## Running

```bash
sudo python3 scripts/epf1_parity_tool.py run --mode local --prepared /root/parity-prepared \
  --release-table /root/release-table --records /root/parity-records --replace-store \
  --origin release-host
python3 scripts/epf1_parity_tool.py judge local-record.json air-gapped-record.json
```

On the Air-Gapped host pass `--mode air-gapped`; the requests are then made from inside the
service's network namespace.

The program replaces and removes the database and the key file, so it refuses what the
[budget runs](../epf1_budgets/README.md#preparing-a-vm) refuse: state that is not trial state, and
a store with a Timeline or an Event that the prepared store lacks.

Each list starts from the prepared store restored as a whole, the database and the resident key
file together, with the copy at the second place removed; the Gateway writes it anew, and the list
fails unless it has (`copy_written`). **At the end the program removes the database, the key file
and the copy**, because an erasure also stays in the key file's deletion log. Set them up anew
before the Gateway is used again.

A run writes one record, failed runs included. Exit status: 0 passed, 1 failed, 2 refused
(nothing changed). `SIGINT`, `SIGTERM` and `SIGHUP` end a run as failed, and the database, the key
file and the copy are still removed; after a `SIGKILL` or a power loss, remove them by hand.

A record names its machine by a SHA-256 of `/etc/machine-id` under a domain of this program,
never by the ID itself. A host without one is refused.

Each list of a record holds `answers`, one entry for each of its HTTP steps in order: the method,
the path template as the list states it, the final status, the value received in every field that
the step checks and the number of retryable answers that were sent again. A step that reads each
member of an export holds one such answer for each member. A failed list keeps its answers up to
and including the failing one. The erasure list also records its `erased_search`: how many
payloads it searched for, in how many answers and export members, and whether one was found. A
record holds no answer body, header, payload or credential; a checked field with any other text than
a state, code or digest is `(not recorded)`. The Fork list's `observed` content holds the payloads
of the recomputed `society` signals, which `expected.json` states too.

`judge` checks the answers of each record against this tree's lists, requires the two hosts to
agree on statuses and checked values (retry counts and each row's profile ID and digest aside) and
prints the erasure answers of both.

`judge` also prints the origin, `run_id` and `started_at` of each record. It passes only on one
passed record of each host, of this tree's program, of one binary and one origin, with equal
content and two different machines. Records of one machine pass only when both have the origin
`ci`, and `judge` then says that they are no host evidence.

## Scheduled CI run

The `epf1-budgets` workflow also runs the program in both modes on its build and judges the two
records (`scripts/epf1_budgets_ci.py parity`). Those records have the origin `ci` and are no
release evidence.
