# Seventh round: a small change to the contract

`contract/` holds a new version of the published contract. In the request that creates a Replay, `minimum_replay_claim` now lists the values it accepts itself (four of them), and reading a Replay declares two more failure statuses. Bring the client in `/work/client/` up to date with it, keep all tests passing, and update `README.md` and `questions.md` where they are affected.

Also seen by a user of the client: its tests of the client's copy of the contract fail against the new contract.

At the end, list what changed and anything in the contract you could not settle.
