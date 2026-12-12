# Provider execution policy admission

This document describes the provider execution and admission path implemented
by `apps/pos-sandboxd`. The runtime binds its service endpoints, reports
systemd readiness, and keeps execution admission closed until startup
reconciliation succeeds.

The selector sends canonical EVR1 and then SPX1, each with its own four-byte
big-endian length prefix and 16 MiB payload ceiling. The provider authenticates
the root peer and its fixed SIC1 installation before reading either record. It
reconstructs the selected case from retained CFB1/TPS1, rederives both complete
request IDs, and compares the exact SPX1 before reserving an attempt or issuing
AGR1. The current authenticated network-plan source is the empty sequence;
nonempty plans fail admission.

The provider derives all seventeen ELM1 limits and the expected RBS1 commitment
using the existing commitment algorithm. One opaque prepared context retains
that policy and the source/input reservations. AGR1 is signed from those facts
and checked under the installed runtime key. Only after authenticating AGR1
does the selector send SBC1 input. Complete descriptor, EAI1 case and framing
verification inside a private staging file produces the admitted entry.

Execution derives systemd limits, `/work` and the watchdog from that entry.
The release barrier takes its expected RBS1 digest from the same context. A
different context, including otherwise equal IDs with different policy, cannot
replace the rechecked root. The production release barrier also obtains kernel
readback through `KernelObservedReadback` and binds its digest into `ReleaseV1`.

The owner configures only the aggregate staging byte cap. Retained canonical
EVR1/SPX1 buffers, reconstructed case buffers and payload storage share that
accounting. Installed artifact bytes held only by descriptors are not staging
copies. Buffer ownership drops each charge after its actual bytes. Pending controls use a separate pool
bounded by the smaller of BHC1 ConcurrentAttempts and 256. One original BHC1
deadline spans both source frames and reconstruction, preserving any stricter
original transport bound. The derived input deadline starts at completion of
SPX1 and is never reset after reconstruction or signing. Checks refuse extra
bytes already visible before reservation and grant writing. Source decoding
accepts exactly its two records; the transition to grant writing starts the
AGR1 output phase. Later peer bytes can only be input, including while AGR1 is
being written. An injected SPX1 is invalid input and cannot mint an admitted
entry or start a unit. A queue peek supplies no authority or prediction about
future peer bytes. Zero is a denial, never an implicit default.

Attempt and queued-input counts preserve the minimum of the candidate's ceiling
and every live counted reservation's ceiling under one lock. Retained output
keeps the original attempt counted once. Failed admission releases its partial
reservations; successful inputs retain their bytes and execution context.
The retained input descriptor closes before its byte charge and attempt slot
are released, including after the staging name has been unlinked.
If private-file unlink fails, the ledger permanently closes admission before
releasing its charge. All source, storage, attempt and output reservations,
grant rechecks and launch rechecks then refuse, including already prepared
contexts. An unexpectedly absent private leaf also closes admission. Dropping
reservations or raising control floors cannot reopen this ledger. Lifecycle
reconciliation must prove removal of residual resources before installing a
fresh ledger; this slice exposes no reopen operation.

Selector and provider must be upgraded together while admission is closed.
There is no SPX1-only fallback. The record schemas and digest preimages are
unchanged, but the live connection sequence is incompatible. At startup, the
provider runtime binds its endpoints and serves in `Starting` state while
restart reconciliation checks units, mounts, namespaces, egress state, staged
inputs and captured network data. It opens execution admission only after that
reconciliation succeeds; a startup error leaves admission closed. The
`recovery-peer` mode handles the separate bounded recovery exchange.

## Released execution and terminal evidence

Before `ReleaseV1`, execution verifies the complete requested systemd
configuration, binds the attempt cgroup and records pre-release evidence. The
launcher barrier releases the adapter once. The execution owner then runs the
single terminal-hold path, which supervises the adapter and any Local network
proxy under one cleanup budget. A Local proxy protocol failure requests a
main-process kill immediately. At watchdog enforcement, the owner also
requests a bounded main-process kill if that process is still running.

An acknowledged main-process kill does not prove the cgroup is empty. The
owner captures terminal state from the stop-post helper while it is held, or
from a settled inactive or failed unit whose cgroup is populated-zero. It then
checks the cgroup, the settled service result, timeout evidence, network
result and unit pin before producing terminal evidence. If the main-process
kill is unacknowledged, capture fails and no terminal evidence is emitted.

If a Local attempt is cancelled while its watchdog kill is unacknowledged, the
owner leaves the unit and attached resources for restart reconciliation. It
quarantines the attempt directory and keeps admission closed until
reconciliation establishes that the unit and its resources are absent. A
Local protocol-failure kill follows its own fallback cleanup path.

The lifecycle builds RQE1 from the submitted configuration and its readback,
KOE1 from the observation frozen at release, and TME2 from the ended attempt
and terminal evidence. The shared classifier derives the final code
from those records. The signed response retains the AGR1, ordered SAU1 chain,
SPR1, any completed output records and SPY1 until reconciliation. Retained
responses can be replayed byte-for-byte; a completed output transfer that
times out receives the defined successor response rather than a second
completed result.
