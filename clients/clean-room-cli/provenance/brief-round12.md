# Twelfth round: the default of an export, and one message

The contract is unchanged.

1. A user reports: `export create` and `golden-path` now ask for `ensemble` by default. Before your eighth round they asked for `events` and `revisions` only. The user wants that earlier default back, with `ensemble` only when the person asks for it. Saving a series, and everything else from the later rounds, stays.
2. When the export folder cannot be made (for example under a read-only folder), the person first sees a "could not remove the half-written export ... No such file or directory" line before the real error. Nothing half-written exists then, so that line should not appear.

Please make both changes in `/work/client/`, adjust the tests, keep all tests passing and update `README.md` where affected. At the end, list what changed.
