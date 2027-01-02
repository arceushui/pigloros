# Tenth round: two more save problems

The contract is unchanged.

1. A series save was incomplete. Before the next run, some of the saved person's data was erased on the server. The next run completed and removed the older folder, although that folder held the only copy of a file whose content had since changed on the server (same name, different content). Never remove an older copy that holds something the new one lacks.
2. When the folder above the output folder can be entered but not listed (for example another owner's folder with mode 0711), `export save` reports that it cannot write the export, after writing every file, and `--series` fails this way on every run.
3. The support for a series saved by an earlier version of this client is not needed: no version with another index has ever been released. Remove it, with its README text.

Please fix these in `/work/client/`, add tests, keep all tests passing and update `README.md` where affected. At the end, list what changed.
