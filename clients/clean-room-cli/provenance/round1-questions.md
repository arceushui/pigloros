# Questions about the contract, and what I assumed

"README" means `contract/README.md`.

## Conflicts between the brief and the contract

1. **Which access token?** The brief asks for one from a file or stdin. Looked in README
   ("Problems": "the protected API has no separate credential scheme") and in
   `openapi.json` `securitySchemes` (only `ownTracksBasic`). *Assumed:* the token is optional;
   when given it is sent as `Authorization: Bearer`, which the contract does not define. The
   OwnTracks `handle:secret` is read the same way. **Is there a real token, and how is it sent?**
2. **A log of each answer, but no persisting.** README "Client cache" rule 2 forbids persisting
   any protected response body, problems included. *Assumed:* the contract wins. The log holds
   status, size, and the id and revision of things made; no protected body and no problem code.
3. **Saving export members.** The same rule names "member body", yet an export is meant to give
   the person a copy. *Assumed:* the client writes no file; it prints base64 and the person
   decides what to save. **May a client write an export member to a file the person names?**

## Missing or unclear in the contract

4. **Missing examples.** README says `examples/` holds a golden pair for each operation. I found
   no success example for `getHealth`, `getLedger`, `createPrediction`, `appendSignal` or
   `ingestOwnTracksLocation`, and no problem example for `artifact-missing`,
   `artifact-untrusted`, `dependency-graph-incomplete`, `mixed-fork-generation` or
   `erasure-repeat-required`. *Assumed:* the stub builds them from the schemas and the registry.
5. **Which refusals prove nothing was committed after a lost answer?** README "Idempotency" and
   each operation's admission order. *Assumed:* a registered problem with status 400, 404, 405,
   409, 410, 413, 415 or 422 settles the request; after a lost answer, 401, 403, 429 and 5xx do
   not.
6. **500 on a keyed request.** Only "Decision Previews" says the same key finishes it. *Assumed:*
   previews are retried automatically; others are reported as unknown and left to the person.
7. **How long is `submitAction`'s key remembered?** README "Idempotency" gives seven days for
   `submitSimulatedAction`; "Purge and readiness" mentions "action receipts" generally.
   *Assumed:* seven days for both, and no resend of `submitAction` after six.
8. **Actor header.** README says every request names the actor, but `openapi.json` declares no
   `x-piglor-actor-entity` on `submitAction`, `submitSimulatedAction` or `getProjection`.
   *Assumed:* send it.
9. **Choosing a consent.** `Session.consents` has no purpose or data categories (README admits
   this). *Assumed:* `--consent`, or the only granted consent with export permitted.
10. **Dropping copies after an erasure.** A client cannot tell when an erasure shown by
    `getErasure` happened. *Assumed:* every positive `client-cache-signal` drops all unsettled
    requests of that actor and Gateway, even newer ones. A dropped request that had committed
    could be committed again if the person repeats the command.
11. **"Last saw" `redaction_generation`** across runs. *Assumed:* remembered within one run only,
    since nothing else from an answer is persisted.
12. **Marking a Fork adversarial.** `CreateForkRequest` has no `condition` member (ensembles
    do). *Assumed:* the label says so, and `compare forks` takes `--adversarial`.
13. **Which refused action for the walkthrough?** *Assumed:* `catalogue_version` 2 at
    `observed_seq` 1, documented as `422 approval-rejected`. It commits nothing but counts
    against the per-minute quota.
14. **Forks the release build refuses.** *Assumed:* the walkthrough records the refusal and goes
    on to erasure, ending with exit 9. **Or should it stop there and erase nothing?**
15. **Calibration of Forks and ensembles.** Their schemas have none. *Assumed:* shown as
    unavailable.
16. **Tick numbers in a comparison.** Events carry none. *Assumed:* the last Tick is
    `recomputed_through_tick` of a complete Fork and the horizon counts back from it.
17. **New values in closed response enumerations** are rejected (exit 6), following rule 5;
    unknown members are ignored, following rule 4.
