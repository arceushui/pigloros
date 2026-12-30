# Third round: what a user saw

The client was run against a real Gateway. Fix what is wrong in `/work/client/`, keep the tests passing, and update `questions.md` if needed. `contract/` is unchanged.

1. Command: `golden-path --run-id ci-run --acknowledge-erasure --acknowledge-external-copies`.
   The request `POST /v1/preferences` was answered 409 with
   `{"code":"incompatible-profile","detail":"this Gateway holds no key for personal data","retryable":false}`, and the command exited 3.
   - Your `README.md` says the walkthrough prints one JSON object per line. The failed step was printed as an indented object over several lines, after the `goldenPath` summary line, with no `step` member.
   - The summary had `"outcome":"failed"`, but `steps` listed only `session`, `authoring-context` and `room`, all `done`. The step that failed was missing.

2. A later, compatible version of the contract may add optional members or operations. The client must keep working then, and its tests must not fail only because of such an addition.

At the end, list what changed.
