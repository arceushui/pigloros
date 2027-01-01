# Ninth round: saving a series again

A user of the client reports three things about `export save --series`. The contract is unchanged.

1. After a complete save, one saved member file was damaged (truncated or deleted). Running the same command again reported the series as complete and exited 0. The same could happen after a power cut during a save.
2. A volume was saved while one of its listed members could not be read for a short while. Every later run into the same folder stays incomplete, and the message does not say what to do about it.
3. When the volume index cannot be written at the very end of a save, the user gets no "incomplete" message and no ordinary error.

Please fix these in `/work/client/`, add tests, keep all tests passing and update `README.md` where affected. At the end, list what changed.
