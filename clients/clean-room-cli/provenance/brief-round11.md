# Eleventh round: running again after a full disk

The contract is unchanged.

A user reports: `export save --series` stopped because the disk was full, on the first volume. They ran the same command again while the disk was still full, and it failed again. After freeing space, the third run was refused with "the export directory must be new, empty, or hold an earlier save of this series". `README.md` says that running the command again works after a full disk. `golden-path --save-export` checks the folder the same way.

Please fix this in `/work/client/`, add a test, keep all tests passing and update `README.md` if affected. At the end, list what changed.
