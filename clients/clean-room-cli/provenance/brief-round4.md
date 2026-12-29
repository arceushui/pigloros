# Fourth round: a review of how the client behaves

A reviewer used the client and saw the following. Judge each point against `contract/` and `BRIEF.md`, fix what is wrong in `/work/client/`, add tests, keep all tests passing, and update `README.md` and `questions.md`. If you think a point is not a fault, say why. `contract/` is unchanged.

1. `session show --url http://192.0.2.1:8080 --actor <id>` (or with `PIGLOROS_URL`) sends the request, with the actor id, over plain HTTP to another computer. Only `owntracks send` refuses such a host.
2. `--log ./out.log` where the path is a symbolic link, or an existing file others can read: the client writes to the link's target and leaves the permissions. `pending list --state-dir ./state` reads through symbolic links inside it and reads files of any size. `export save <id> --dir ./out` where `./out` is a symbolic link or an existing folder others can read: it writes there without a word.
3. `export save`: member 1 comes back with the listed size but other bytes, which do not match its listed digest. The client saves it and exits 0.
4. `session context`, then an erasure happens elsewhere, then `session context` again (`redaction_generation` went from 0 to 1): an unsettled request kept in the state folder is still there.
5. The first send of `erasure request` is answered 503 `erasure-admissions-closed` with `retryable: false`; the client exits 5 (outcome unknown).
6. `preview evidence <id> --ensemble <id> --all` where `next_cursor` and `knowledge_next_cursor` happen to hold the same string: the client stops with "paging does not advance".
7. `export get <id> --all` where page two reports another `generation` and manifest digest than page one: the pages are merged and the client exits 0.
8. `owntracks send` with a credential `longhandle:1`: every `1` in the printed output, messages and log is replaced by `[redacted]`.
9. `timeline events <id> --all` or `timeline projection <id> --all` against very many large pages: memory use has no limit in bytes.
10. `golden-path` where the session has no or two consents that permit export: the failed line says step `room`, operation `createScenarioRoom`, although no such request was sent. The Fork steps also always ask for effective tick 2, whatever the earlier action answered.
11. `golden-path --wait-timeout inf` (or `nan`) is accepted. After an erasure, damaged `.json` files and leftover `.tmp` files stay in the state folder. A 400 `unsupported-version` marked `retryable: true` is retried. `pending retry` sends an entry whose file was changed by hand without checking it.

At the end, list what changed.
