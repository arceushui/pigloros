# Questions about the contract that are still open

"README" means `contract/README.md`.

1. **Digests: the brief and the contract disagree.** The brief says to treat digests as opaque.
   README "Client cache" requires that a client saving an export check member 0 against
   `repro_manifest.digest`, which is BLAKE3, and Python's standard library has none. *Assumed:*
   the contract wins for this one check, so the client carries its own BLAKE3
   (`pigloros_client/blake3.py`). Every other digest stays opaque.
2. **Test data for that check.** README says the manifest is hashed under
   `PiglorOS.GatewayExportManifest.v1`, but the export examples hold placeholder digests
   (`6060...`), and `export-member-bytes` does not match its listing. The domain construction
   could not be checked against a real value. **Please publish one export whose digests are
   real.** Four `idempotency_key_digest` values in other examples are placeholders too.
3. **Log against "no persisting".** The brief asks for a log of each request and answer; README
   "Client cache" rule 2 forbids persisting protected answers, problems included. *Assumed:* the
   contract wins; for protected operations only status, size, and id and revision of things made.
4. **Missing examples.** No success example for `getHealth`, `getLedger`, `createPrediction`,
   `appendSignal` or `ingestOwnTracksLocation`, though README says `examples/` covers every
   operation. The stub builds them from the schemas.
5. **"Last saw" `redaction_generation`** (README "Client cache" rule 3). The exception to "do not
   persist" does not list it. *Assumed:* remembered within one run only, so a rise between two
   runs is noticed only through `getErasure`.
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
