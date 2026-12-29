# Brief: a command-line client for the Gateway v1 API

You are the independent author of a client. The folder `contract/` holds everything that is published about the API: `README.md`, `openapi.json`, `problem-types.json`, the mode profiles, and the examples. It is your only source about the API.

Rules:
- Use only `contract/`, this brief and the public documentation of Python. Don't search the web for this project, its source code or other clients of it. If something in the contract is unclear or missing, don't guess silently: write it in `questions.md` (what you needed, where you looked, what you assumed) and go on.
- `contract/` is read-only. The paths of source files or scripts it mentions aren't available to you and you don't need them.

Deliver in `/work/client/`:
- Python 3.12, standard library only. No other import, no download, no build step. Runs as `python3 -I -m` or as a single start file; say which in `README.md`.
- Commands for each served operation, grouped: session; rooms, Preferences and OptionSpecs; decision preview; simulated action; Events and Projection; Fork, ensemble and result comparison; export; consent revocation; erasure; and `golden-path`, which runs the whole walkthrough of the contract from session to erasure, including one ordinary Fork and one clearly labelled adversarial Fork, and one refused action.
- Operations the contract marks as draft (evidence and Replay) must say "not served yet" and exit without failing the run. Keep them easy to add.
- JSON results on standard output, messages on standard error, documented exit codes. An optional log of each request and answer, without the access token or other secrets.
- Correct handling of: paging and cursors; idempotency keys, with the same key and same body after a lost connection, a timeout or an unknown outcome, and never a second commit; every problem type in the contract, with its meaning in plain words; unsupported versions; withheld, incomplete and deleted results. Treat digests as opaque values.
- Everything that comes from a preview, action, Fork or ensemble is labelled simulated. The active mode (Local or Air-Gapped) is always shown. Calibration that is unavailable is shown as unavailable, never as a score.
- The access token comes from a file or standard input, never from an argument, and is never printed.
- Answers from the server are untrusted: check their shape, limit their size, and don't let control characters reach the terminal.
- `tests/` with `unittest`: a small stub server that answers with the contract's own examples, every command, every problem type, paging, retries after a cut connection, and hostile answers. The tests must pass with `python3 -I -m unittest` or a documented command.
- `README.md` for users, in plain words, and `questions.md`.

Work until the tests pass and you have checked your client against each operation in `openapi.json`. At the end, list what is done, what isn't, and your open questions.
