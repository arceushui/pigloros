# Fifteenth round: two retry rules every client must keep

The contract is unchanged. These two rules are part of what a conforming client must do. The client
breaks both.

1. A request other than a `GET` is **unsettled** after no answer, a `500`, `503` or `504`, or a
   problem marked `retryable`. Until it is settled, a keyed one is not sent again under a new
   `Idempotency-Key`, and one without a key is not sent again.
2. After problem code `unsupported-version`, the same method, target and body are not sent again.

Both rules hold for as long as the client remembers anything, not only within one run of a command.

A reviewer saw: after a `429` with `retryable: true`, or a `503` such as
`erasure-admissions-closed`, running the same command again sends the same body under a new key,
because the record of the unsettled request was dropped. After `unsupported-version`, running the
command again sends the same request again.

Please make the client keep both rules, for every operation it sends. Check also that sending a
second, different request of the same operation does not make the client forget an earlier
unsettled one. Tell the person plainly what is being kept and what they can do. Change the tests and
README text that describe the old behaviour, add tests for the two rules, keep all tests passing,
and change no other behaviour. List what changed, and say where either rule could not be kept.
