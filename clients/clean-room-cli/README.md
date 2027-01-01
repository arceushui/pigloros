# A command-line client for the PiglorOS Gateway v1

It runs as a **single start file** on Python 3.12, with the standard library only:

    python3 -I pigloros.py <group> <command> [options]

Keep `pigloros.py` next to the `pigloros_client/` folder. `-h` works at every level.

Everything the Gateway previews, simulates or forks is **simulated**. Nothing here acts in the
real world.

## First steps

The operator gives you two ids: your **actor id** and, for rooms, a **consent reference**.

    export PIGLOROS_ACTOR=01JC0GATEWAYF1XTVREACT0R00
    python3 -I pigloros.py session show
    python3 -I pigloros.py session context

The Gateway address is `http://127.0.0.1:8080`; change it with `--url` or `PIGLOROS_URL`. It must
be on this computer (`localhost`, `127.0.0.1` or `::1`; a port, if given, is 1 to 65535): the API has no login, so the client sends
nothing to another host, over HTTP or HTTPS. Only `host health` and `ledger show`, which are public
and name nobody, may ask another host.

## The whole walkthrough

    python3 -I pigloros.py golden-path --consent <CONSENT> \
        --acknowledge-erasure --acknowledge-external-copies

**This ends by erasing your private data on the Gateway, including data you made before.** It
cannot be undone. It makes and reads **every volume** of your export (see below) before it revokes
or erases anything. The export asks for all three classes, `events`, `revisions` and `ensemble`, **but an export does not
hold all your data** (see [What an export does not hold](#what-an-export-does-not-hold)): erasing
can destroy data you have no copy of. The export is read but not saved. To keep a copy, add
`--save-export <new or empty directory>`; if the copy is incomplete, nothing is revoked or
erased.

It does, in order: session, authoring context, room, Preference, OptionSpec, preview, one
simulated action, one action that must be refused, an ordinary Fork, an adversarial Fork (a
deliberately hostile what-if, not a forecast), a comparison, export, consent revocation and
erasure. It prints one JSON object per line. Each line
but the last is one step, named in `step`. A step that was refused or got no usable answer has
`"ok": false` and the `problem` or `error`; a step answered with an unfinished or failed result
prints that answer, and the summary gives its status. The last line is the `goldenPath` summary, whose `steps` include the one
that failed. (A mistake in the command itself, found before anything is sent, prints no lines.)

- Forks need the operator's full set-up: erasure authority, `--allow-positive-registration` over
  an installed live profile, and the installed deterministic profile. A release build set up that
  way runs them. When a Fork is refused, the walkthrough
  skips the Forks and the comparison, carries on to erasure, reports itself `failed` and ends
  with exit code 9.
- If anything else fails, or an outcome is unknown, it **stops before revoking or erasing**. After
  exit 5, run again with the same run id; if the same step stays unknown, `pending drop` its key.
  A new run does not send an identical unsettled request under a new key (see below).
- It prints a run id. Running again with `--run-id <id>` (and the same options) repeats the same
  requests, so nothing is committed twice. If it stopped after the consent was revoked, it tells
  you the command that finishes the erasure.

## Commands

| Group | Commands |
|---|---|
| `session` | `show`, `context` |
| `room` | `create --file`, `derive ID --parent-revision N --file`, `get ID REV` |
| `preference` | `create --weight dim=micro ...` (or `--file`), `get ID REV` |
| `option-spec` | `create --file`, `get ID REV` |
| `preview` | `create --room ID:REV:DIGEST --preference ... --option-spec ... --profile P`, `get ID [--wait]`, `evidence ID [--ensemble ID] [--all]` |
| `action` | `simulate --preview ID --body-entity ID --kind impulse --params X Z --observed-seq N`, `timeline ID --file` |
| `timeline` | `create --name N`, `events ID [--all]`, `projection ID [--all]`, `signal ID --dimension D --value V` |
| `fork` | `create --preview ID ...`, `get ID [--wait]` |
| `ensemble` | `create --preview ID --file`, `get ID [--wait]`, `result ID` |
| `compare` | `forks --ordinary ID --adversarial ID` |
| `replay` | `create --export ID --timeline ID --manifest-digest D` (or `--file`), `get ID [--wait]` |
| `export` | `create --acknowledge-external-copies [--include C] [--continue-from ID]`, `get ID [--all]`, `member ID INDEX`, `save ID --dir DIR [--series]` |
| `consent` | `revoke CONSENT` |
| `erasure` | `request --scope private-subject-data` (or `consented-shared-data`) `--impact-acknowledged`, `status ID` |
| `pending` | `list`, `retry KEY`, `drop KEY` |
| `ledger`, `host`, `owntracks` | `ledger show`, `ledger predict --file`, `host health`, `owntracks send` |

`--file` takes a JSON request body shaped like the contract's examples (`-` reads standard
input). For rooms you may give just the descriptor.

### Refused before sending (exit 2)

The client does not send what the contract says cannot be accepted, and says why:

- anything outside the published shape or limits: `--limit` is 1 to 100, a member index 0 to 1023,
  a cursor must be passed as it was given, and `timeline create` needs `--name`;
- labels and rationales over 128 **bytes**, and text that is not valid UTF-8;
- a Signal whose `--entity` is not the `--actor`; an action whose two actor IDs differ or whose
  `params` are whole numbers (write `1.0`);
- rooms naming Plugins other than the four the Gateway ships, each `0.1.0`;
- `replay-v1` for a preview, Fork or ensemble, and `live-*` profiles for a Fork or ensemble;
- Interventions out of order, with gaps in `ordinal`, or outside the Fork's Ticks as far as the
  request shows;
- ensembles with fewer than 2 conditions, no adversarial one, a condition without Interventions,
  `replicates`, `reissue_content_mode` or `min_complete`, or a measure other than `world.body.v1`
  positions and linear velocities;
- a Replay other than `recorded-replay` with `replay-v1`;
- erasure of `public-record`, `aggregate` or `structural-audit-metadata`, which are always kept.

Some of these are things v1 does not serve **yet**; a later contract needs a client update. Rules
that depend on what the host holds (consents, heads, installed profiles, the room's limits) and
limits on the host's binary encoding (4,096 bytes for a room descriptor or an action, 262,144 for
counterfactual content) are left to the Gateway.

`preview evidence` shows what a preview rests on; with `--ensemble` also what each simulated rule
read. That is not a claim of cause.

A Fork from the command line:

    python3 -I pigloros.py fork create --preview <PREVIEW> --timeline <TIMELINE> --seq 1 \
        --horizon 3 --profile deterministic-local-v1 --label Ordinary \
        --target <SOCIETY> --set signal_a=250000@2

## Replays

A Replay checks one of your Timelines against the records kept in one of your exports.

    python3 -I pigloros.py export create --acknowledge-external-copies
    python3 -I pigloros.py export get <EXPORT>          # data.repro_manifest.digest
    python3 -I pigloros.py replay create --export <EXPORT> --manifest-digest <DIGEST> \
        --timeline <TIMELINE>
    python3 -I pigloros.py replay get <REPLAY> --wait

The export must include `events`, and `--export` is the volume that holds the whole Timeline (a
Timeline cut across two volumes has no Replay record). `<TIMELINE>` is the id of one of your own Timelines; the export's
member list does not show Timeline ids. `replay create` prints `replay_id`: use that, not
`data.request_id`. Only `recorded-replay` with `replay-v1` is served, which is the default; the
default `--minimum-claim` is `exact`; the others are `exact-authoritative-with-redacted-views`,
`structural-only` and `unverifiable-artifacts-missing`.

A Replay can be `complete` without having verified anything: read `verification_outcome`. Any
outcome but `verified-exact` ends with exit code 9 and a note: for instance `diverged`,
`invalid-manifest` (an unsigned export, or inputs the current trust policy revokes) or
`incompatible-profile` (the release was replaced).

## Keeping a copy of your export

To get everything an export can give (which is **not all your data**, see below):

    python3 -I pigloros.py export create --acknowledge-external-copies
    python3 -I pigloros.py export save <EXPORT> --series --dir my-export

There are three classes: `events` (Timelines you own, and Forks made from them), `revisions`
(your Preferences and OptionSpecs) and `ensemble` (records of your counterfactual requests and
results). Without `--include`, `export create` asks for all three. With `--include` it asks for
exactly the classes you name.

### What an export does not hold

An export is **not a copy of all your data**, even with all three classes and every volume. Do not
erase in the belief that you have one. It does not hold:

- the Timelines of your Scenario Rooms;
- counterfactual Fork Timelines, and what those Forks computed after they branched;
- your `counterfactual-results` Timelines as such: `ensemble` has only their request and result
  records, other Events there being withheld;
- Decision Previews;
- host Timelines;
- your Events in other Timelines, and Events by others about you.

What it does hold is not always whole:

- Many reads hide some content from you, and so does the export. In `events`, an Event of a type
  its subject controls, or of another entity, is a **withheld row**: only its position is kept.
  A Fork of yours that another entity owns has no owner named. (`ensemble` discloses a little more
  than the reads do.)
- The time of an unsigned Event is left out, and withheld rows have no hash, so the chain cannot be
  checked again across them.
- An erased revision keeps only its identity and subject, and erased or unavailable members have no
  bytes.

### When it does not fit in one export

A large history is a **series** of **volumes**, each an export of its own. `export get` says when
more data remains. With `--series` the client makes every volume that does not exist yet and saves
each one:

    my-export/volumes.json            which volumes are here (ids and marks only)
    my-export/volume-0001/            signature.json and members/, as below
    my-export/volume-0002/ ...

You may give the id of any volume. If it stops (busy Gateway, lost connection, full disk), run the
**same command again**: it goes on (see below). After a full disk, free some space first; running
it too early does no harm. It waits and tries again by itself
when the Gateway is busy or slow (`429`, `503`, `504`). Until every volume is there the series is
**incomplete** and the command does not exit 0. Do not revoke the consent before it has finished:
members cannot be read afterwards. The volumes are not one moment in time; data added while you
save may appear in a later volume. To make one volume by hand:
`export create --continue-from <EXPORT> --acknowledge-external-copies`.

### Running it again

Every run checks the files of the volumes already saved (size and SHA-256, noted in `volumes.json`):

- **Whole and complete:** left as it is.
- **A file damaged or deleted** (also by a power cut): the volume is fetched again. The damaged
  folder is kept as `volume-0002.old-1`, since it may hold files the Gateway no longer gives.
- **Saved incomplete** because a member could not be read: the volume is fetched again. If that
  was a passing fault, this completes it. If the run brings nothing new, the folder is not changed.
- **A member that cannot be read any more** (erased, or consent withdrawn) cannot be fetched, by
  any run. The series stays incomplete and the note names the members. Keep the folder: it may
  hold the only copy. To save what an export can still give, run the command with a new `--dir`.

An older folder is removed only when the new one has every file in it, byte for byte. A file that
has the same name but other content now (an erasure changes the manifest, `members/0.cbor`) keeps
the older folder. The same goes for what a cut-off run left behind. If `volumes.json` itself is
damaged, the client says so and changes nothing: save into a new `--dir`.

### One volume

    python3 -I pigloros.py export save <EXPORT> --dir my-export

saves only that volume. If it is not the whole series, it says so and exits 9. It
writes the layout the contract gives for a saved export, readable only by you:

    my-export/signature.json        the manifest's signature (only if the export is signed)
    my-export/members/0.cbor        member 0, the manifest
    my-export/members/<index>.cbor  every other member; the last may hold the replay records

If writing fails (a full disk), what was written is removed again, so the same command can be
repeated. A run that is killed or loses power can leave files behind: then use a new directory.

The directory must be new, or empty, yours and closed to others (`chmod 700`); a symbolic link is
refused. Nothing is written unless **every** member matches its digest (member 0 the manifest's).
If one does not, for instance because an erasure came in between, the client starts again, and
after three tries saves nothing (exit 6). A member that is listed but cannot be read makes the save
incomplete (exit 9); such a directory is not filled in or checked later, so save again into a new
one. **A saved export is your copy: an erasure cannot recall it.**

## What you see

- **Standard output:** JSON with `operation`, `mode` (`Local`, `Air-Gapped` or `unknown`),
  `simulated`, `data` and `notes`. A refusal has `"ok": false` and a `problem` with its meaning
  in plain words. Other errors (no connection, unacceptable answer, wrong arguments) print
  nothing here.
- **Standard error:** the mode, notes and error messages.
- To learn the mode, the client may read your Session once in addition to your command.
- `notes` tells you when something is **withheld, erased, unfinished, incomplete or degraded**.
  Calibration that does not exist is shown as unavailable, never as a score.
- One page is read by default for events, Projections and exports; `--all` follows every page. A
  note says when more follows.
- Building an export takes the Gateway a while. Unless you give `--timeout`, export requests and
  `replay create` may take 60 seconds each. Checking digests adds about a second per MiB.
- `--all` collects at most 32 MiB of answers. Events and Projections then print what they have,
  say where to continue, and exit 9; exports and evidence stop with exit 9.
- If the pages of an export describe different versions of it, they are not mixed: the read starts
  again, and after three tries ends with exit 4.
- Members the client does not know are left out, as the contract requires.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | Fault inside the client |
| 2 | Wrong arguments or unreadable input |
| 3 | The Gateway refused; repeating will not help |
| 4 | Refused for now; try later |
| 5 | **Outcome unknown**: it may or may not have happened |
| 6 | The answer broke the contract or a safety limit |
| 7 | Unsupported version |
| 8 | No connection; nothing was sent |
| 9 | Failed, incomplete or unfinished result, or the walkthrough did not do every step |
| 130 | Interrupted |

## Lost connections and retries

Before sending anything that changes something, the client writes the request down. It is
**unsettled** when there was no usable answer, the answer was `500`, `503` or `504`, or the problem
is marked `retryable` (a `429`, say). It stays written down, also for later runs, until it is
settled.

Most requests that change something carry an **Idempotency-Key**. Every retry sends the same key
and the same bytes, so the Gateway does it only once. The client retries by itself up to
`--retries` times (3), also after a server error (500), and sits out a `Retry-After` of at most
`--max-wait` seconds (60). While the request is unsettled:

- run the same command again, or `pending retry KEY`: the same key is sent;
- the same request with another `--key` is refused (exit 2). Without `--key` the earlier key is
  used, also by `golden-path` with another run id, through `localhost` instead of `127.0.0.1`, or
  with the members of a `--file` in another order.

`timeline create`, `timeline signal`, `ledger predict` and `owntracks send` have **no key** in the
contract. An unsettled one is **not sent again**, not even after a `429`: the command says so (exit
5, or 4 if it was only refused). Check whether it was done.

`pending list` shows what is kept. `pending drop KEY` makes the client forget a request (for one
without a key, `KEY` is the `nokey-...` name shown there). Sending it afterwards could do it twice.
A different request does not replace an earlier unsettled one.

What settles a request:

- a success (`200`, `201`, `202`);
- a refusal that is not retryable, if **every** send was refused (a refused simulated action may
  still leave an empty Timeline that counts against your limit). A `503` that says erasure
  admissions are closed, or that an erasure has to be repeated, means nothing was done (exit 3),
  but the request stays unsettled like any `503`;
- once an answer was lost or was a server error, **only a success**. A later refusal does not show
  that the first send did nothing, so the client reports *outcome unknown* (exit 5);
- you, with `pending drop`.

`action timeline` with an unknown outcome is not resent after six days, because the Gateway forgets
action keys after seven.

**Unsupported version (exit 7).** When the Gateway answers `unsupported-version`, the client never
sends that request (same method, address and body) to it again, reads included. It notes this in
`unsupported/` in the state folder, in a file named by a digest that holds none of your data. Send
a different request, or ask the operator which versions the Gateway serves. The client forgets only
if you delete the file, which the message names.

Unsettled requests are kept in `~/.local/state/pigloros-client/pending/` (or `--state-dir`),
readable only by you. They hold what you sent, never a credential or an answer. Records that are
links, too large, or changed since the client wrote them are not used. `pending list` shows them as
`damaged`. While there is **any** such record, no request that changes something is sent, whatever
it is: the record may be that very request, and a new key could do it twice. Check whether it was
committed, then `pending drop` its file name (or key, if `pending list` can show it).
`pending retry` also refuses records written by an earlier version of this client; run the original command again instead, which reuses the key.

The state folder must be yours, not a symbolic link and not writable by others (`chmod go-w`);
otherwise every command stops with exit 2 before anything is sent. Neither it nor an export folder
may be written with `..` after a name.

**Limits.** The client remembers only what is in its state folder: another `--state-dir`, a
deleted folder, another port leading to the same Gateway or two commands running at the same moment
get round the rules above.

**After an erasure** reports that clients must drop their copies, **every** unsettled request is
dropped, whoever it was for, with any damaged or half-written file beside it. One of them may
have been committed, so repeating its command can do it twice. To notice an erasure
made between two runs, the state folder keeps one number per Gateway, the last
`redaction_generation` seen (`seen.json`). It is noticed when you run `session context`,
`erasure status` or `export get`.

## Privacy and credentials

- **There is no access token and no login.** The Gateway and this client run on the same
  computer, and anything on that computer that can reach the Gateway is trusted by it.
- The only credential is for the OwnTracks bridge: `owntracks send --credential-file` reads one
  line, `handle:secret`, from a file or `-`. It is never printed, and is sent only to this
  computer. If the secret is shorter than 8 characters, it cannot be blanked out of text without
  ruining it, so the Gateway's error wording is not shown for that request.
- `--log FILE` appends one JSON line per attempt. The contract forbids a client from saving the
  answers of protected operations, so for those the log holds the request's method, path,
  headers and size, and the answer's status and size (plus the id and revision of what you made).
  Full bodies are logged only for `host health` and `ledger show`. The log must be a new file or
  your own file that others cannot read (`chmod 600`), not a link; otherwise nothing is sent. If
  writing it fails later (a full disk), a warning says the log is incomplete, and the command still
  prints the answer and ends with its usual exit code.
- The only answers the client saves are those you ask for with `export save`. `export member`
  prints one member as base64.

## Tests

From this folder:

    python3 -I -m unittest

They start a stub Gateway on 127.0.0.1 and need the contract in `../contract` (or set
`PIGLOROS_CONTRACT`).

`pigloros_client/schemas.json` is a copy of the schemas in `openapi.json` with the descriptions
removed. A test fails when the contract no longer publishes something in that copy. Members,
operations and problem types that a later contract adds do not fail it, and
`tests/test_later_contract.py` runs the whole suite against a copy of the contract with such
additions.

## A newer contract

The client ignores answer members it does not know, explains an unknown problem type from its
HTTP status and `retryable`, and has no command for an operation it does not know. A request file
given with `--file` may use members newer than the client: they are sent as written, with a
warning on stderr (so check the warning for misspellings).
