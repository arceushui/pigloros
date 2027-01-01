# Eighth round: the export has changed form

`contract/` holds a new version of the published contract. The subject export has changed: read every part of `contract/` that concerns creating, reading and downloading an export, and its manifest. Bring the client in `/work/client/` fully up to date with it, including everything a person needs to get all of their data when the contract says it does not fit in one export. Keep all tests passing, and update `README.md` and `questions.md` where they are affected.

Seen by a user of the client: against the new server, saving an export now fails with "members 0 did not match their digest or size three times over". Its tests of the client's copy of the contract may also fail against the new contract.

At the end, list what changed and anything in the contract you could not settle.
