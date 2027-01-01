# Sixteenth round: requests the contract cannot accept

The contract is unchanged.

A reviewer saw:

1. `timeline create` without `--name` sends `{}`. The contract's `CreateTimelineRequest` requires
   `name`, so the form your help text and README show as optional can never succeed.
2. A `--limit` above the contract's maximum is sent as it is.

Please fix both, and check every other command for the same mistake: an option or input that can make
the client send a request the contract cannot accept. Refuse such input before anything is sent and
say why. Do not invent values the person did not give, unless the contract states a default. Add
tests, keep all tests passing, change no other behaviour, and list what changed.
