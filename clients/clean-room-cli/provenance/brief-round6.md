# Sixth round: the contract has changed

`contract/` holds a new version of the published contract. Among other things the Gateway now serves Replay, and subject export has changed. Read the new contract against `BRIEF.md`, bring the client in `/work/client/` up to date, keep all tests passing, add tests, and update `README.md` and `questions.md`.

Also seen by a user of the client:

1. After `export save`, the folder does not have the layout the contract describes for a saved export, so someone checking the export offline cannot read it.
2. Against the Gateway that goes with this contract, check what `export` and `replay` commands do now; a command written for the old contract may refuse a good answer.
3. The README says a release build of the Gateway cannot run Forks. A release build now runs them.

At the end, list what changed and anything in the contract you could not settle.
