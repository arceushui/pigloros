# Fifth round: more behaviour a reviewer saw

Judge each point against `contract/` and `BRIEF.md`, fix what is wrong in `/work/client/`, add tests, keep all tests passing, and update `README.md` and `questions.md`. If you think a point is not a fault, say why. `contract/` is unchanged.

1. `preference create --weight nature=800000` loses the connection after sending (exit 5). The kept record then becomes unusable (cut short, replaced by a link, or `chmod 622`) and the same command is run again: a warning "not using pending record" is printed, the request is sent with a new `Idempotency-Key`, the answer is 201 and the client exits 0, so the thing may exist twice. The README says nothing is sent while a damaged record might be this request.
2. `pending list --state-dir ./state`, where `./state` is a symbolic link or `chmod 777`, is accepted without a word.
3. `export save <id> --dir ./link/.`, where `link` points to an empty private folder, writes through the link and exits 0, while `--dir ./link` is refused.
4. `--url 'http://[::1' session show` prints "internal client error: ValueError" and exits 1 instead of a usage error. `--url http://127.0.0.1:0` silently uses port 80.
5. `timeline create --log f`, answered 201, where writing the log then fails (full disk): exit 2 "cannot write the log file"; the created id is never printed and nothing says the Timeline was created.

At the end, list what changed.
