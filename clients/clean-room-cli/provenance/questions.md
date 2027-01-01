# Questions about the contract that are still open

"README" means `contract/README.md`.

1. **Digests: the brief and the contract disagree.** The brief says to treat digests as opaque.
   README "Client cache" requires that a client saving an export check member 0 against
   `repro_manifest.digest`, which is BLAKE3, and Python's standard library has none. *Assumed:*
   the contract wins for this one check, so the client carries its own BLAKE3
   (`pigloros_client/blake3.py`). Every other digest stays opaque.
2. **Test data for the export digests.** README says the manifest is hashed under
   `PiglorOS.GatewayExportManifest.v3` and each other member under
   `PiglorOS.GatewayExportMember.v1`, but the export examples hold placeholder digests
   (`6060...`), and `export-member-bytes` does not match its listing. Neither construction could be
   checked against a real value, and `export save` now depends on both: if the client reads them
   wrongly, every save fails. **Please publish one export whose digests are real.** Four
   `idempotency_key_digest` values in other examples are placeholders too.
3. **Log against "no persisting".** The brief asks for a log of each request and answer; README
   "Client cache" rule 2 forbids persisting protected answers, problems included. *Assumed:* the
   contract wins; for protected operations only status, size, and id and revision of things made.
4. **Missing examples.** No success example for `getHealth`, `getLedger`, `createPrediction`,
   `appendSignal` or `ingestOwnTracksLocation`, though README says `examples/` covers every
   operation. The stub builds them from the schemas.
5. **"Last saw" `redaction_generation`** (README "Client cache" rules 2 and 3). Noticing a rise
   between two runs means keeping the number, which the exception to "do not persist" does not
   list. *Assumed:* keeping that one store-wide counter per Gateway is allowed, and that an
   Export's `generation` ("the store's redaction generation") is the same number.
6. **Which `createFork` answers count as "refused"** in the walkthrough? *Assumed:* any 4xx that
   is not retryable, on a key whose sends were all answered. A retryable one, or an unknown
   outcome, stops the run before anything is erased.
7. **A Fork still running** when the walkthrough's wait ends. README says step 10 needs nothing
   from steps 7 to 9, but not whether to erase under a running Fork. *Assumed:* stop.
8. **Evidence paging when one list ends first.** Without its cursor a list starts again at page
   one. *Assumed:* the client ignores a finished list on later pages.
9. **Saved export with a member that cannot be read.** README calls it incomplete. *Assumed:*
   keep what was read, say it is incomplete, and in the walkthrough do not revoke or erase.
10. **Retrying a non-retryable 503** on a keyed request. README "Retrying a keyed request" says a
    5xx leaves it open and the same key may be sent again. *Assumed:* not automatically when
    `retryable` is false; the person decides.
11. **The refused action after a lost answer.** It can never commit, but by the retry rule it
    stays unknown. *Assumed:* the rule applies; the walkthrough marks the step unknown and fails.
12. **A success status added later.** README "Compatibility" rule 5 lets a v1 revision add a
    response. If an existing operation then answers with a new 2xx, a client cannot know what it
    means or whether it settled a keyed request. *Assumed:* it is not accepted as a usable
    answer. Members and operations that are added later are not affected.
13. **A Gateway reached under another name.** README lets the operator add `--allowed-host` names
    (containers). *Assumed:* this client runs on the Gateway's host, so it uses only `localhost`,
    `127.0.0.1` and `::1` for anything but the public reads.
14. **Which 503s prove nothing was done?** "Retrying a keyed request" says any 5xx leaves a
    request open, while "Erasure" says nothing is requested under `erasure-admissions-closed`.
    *Assumed:* the specific statement wins on a first send, also for `erasure-repeat-required`
    ("without reading the body or recording anything"). Other 503s stay unknown.
15. **Checking the manifest signature.** The `manifest_signature` carries its own `public_key`, and
    nothing says how a client learns that the key is the host's. "Role-bound" Ed25519 is not
    defined here either, and Python's standard library has no Ed25519. *Assumed:* the client saves
    `signature.json` and does not verify it, and says so.
16. **The exact form of `signature.json`.** README "Client cache" rule 2 names the file, not its
    encoding, and the later paragraph on saved exports in the same section does not mention it or
    the `members/` folder. *Assumed:* rule 2's layout; the file is the `manifest_signature` object
    as JSON. An unsigned export has no such file.
17. **Which Timeline is in an export?** `createReplay` needs the `timeline_id` of an `events`
    member, but an export lists only each member's `ref` (a digest); nothing in the `Export` maps
    it to a Timeline. *Assumed:* the person names one of their Timelines; a wrong one is `404`.
18. **Where the Replay's id is.** The `replay-admitted` receipt's `request_id` differs from the id
    in `operation_url`, while for a Fork they are the same and "From start to finish" reads
    `request_id`. *Assumed:* a Replay's id comes from `operation_url`, as "Resources" says.
19. **`createReplay` and retrying.** README "Idempotency" lists the served keyed routes without
    `POST /v1/replays`; `openapi.json` requires the key. *Assumed:* it is keyed and retried like
    the others.
20. **A "compatible" change that was not.** The manifest domain moved from `v1` to `v2`,
    `timeline_id` became required in `CreateReplayRequest`, and `export_id` and `timeline_id` in
    `Replay`. The Draft Replay may change; the domain change breaks every v1 client that saved
    exports, and rule 5 does not allow it. *Assumed:* only the new form is supported.
21. **The same kind of change again.** `CreateReplayRequest.minimum_replay_claim` went from a
    reference to `ReplayClaim` to its own list of four values. It narrows a request and changes a
    keyword, which README "Compatibility" rule 5 does not allow within v1. It changes nothing in
    practice if `incompatible-profile` was always refused, as the description says. *Assumed:* only
    the new list is valid.
22. **The layout of a saved series.** README "Client cache" asks for "one such folder or archive
    per volume" and names nothing. *Assumed:* `volume-NNNN` folders, plus `volumes.json` holding
    only ids and "is this volume complete", which the same section lets a client keep.
23. **Checking that a series is whole.** README "Offline evaluation" describes links between
    volumes carried in the manifest, whose format the contract does not publish. *Assumed:* the
    client checks the `series` block (same `series_id` and `include`, numbers rising by one, until
    `more` is false) and leaves the manifest links, and joining of Timeline parts, to the offline
    evaluator. It requires `series`, which the schema leaves optional but says is always served.
24. **What the walkthrough should include.** Step 10 does not say. *Decided by the
    product owner (2027-01-01):* by default `events`, `revisions` and `ensemble`, for
    `export create` too, so that nobody erases data that was never exported. *Note:* README "Subject scope" shows that
    all three classes still leave data out (Room and counterfactual Timelines, Decision Previews and
    more), so the default cannot achieve that aim; the client says so and does not claim otherwise.
25. **A series that cannot be continued.** Nothing says what to do if a later volume can never be
    made (for instance, the store is full or the consent was revoked). *Assumed:* the series stays
    incomplete, and the walkthrough revokes and erases nothing.
26. **Old export examples against new rules.** `compatibility/examples/` still has the
    `export-too-large-*` refusals, which "stay valid" for the whole window, while "Series" says no
    size is refused; and the manifest domain changed again (`v2` to `v3`), which rule 5 does not
    allow. *Assumed:* the current text; only `v3` is accepted.

27. **Marks of saved files.** To notice a damaged save, `volumes.json` now notes the size and SHA-256
    of each saved file. Looked in: README "Client cache" (a client may keep "kind, id, revision, time
    and mark" and must not persist managed representations). *Assumed:* a size and digest of a file in
    the person's own saved export is a "mark" and not a representation. The current `getExport` cannot
    serve instead, because after an erasure it no longer describes what was saved.
28. **What settles a request that was only refused?** README "Retrying a keyed request" says a
    `4xx` to the first send committed nothing; round 15's rule says a retryable one leaves it
    unsettled "until it is settled", without saying by what. *Assumed:* a success, or a
    non-retryable refusal when every send was refused. The same holds without a key.
29. **Unsettled against erasure.** "Client cache" makes the client drop every unsettled request
    after an erasure. *Assumed:* that wins over keeping it. The notes of `unsupported-version`
    refusals are kept: they are digests, not requests or representations.
30. **What "cannot accept" covers.** Besides schemas and limits, README states refusals for things
    not served yet (ensemble controls and replicates, other Replay pairings, Fork profiles).
    *Assumed:* the client refuses these too. It still sends members a closed schema does not
    declare (with a warning, for later contracts), and `catalogue_version` other than 1, which
    "A refused action" documents sending on purpose.
