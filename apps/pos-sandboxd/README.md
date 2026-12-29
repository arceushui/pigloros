# systemd Sandbox Provider components

This package implements the Linux systemd Sandbox Provider. The provider-neutral protocol and
reference evaluator live in `crates/pos-reference`. The `pos-sandboxd` binary provides the
`provider-runtime`, `launch-barrier`, and `recovery-peer` modes described below.

`SystemCallFilter` compiles a canonical selected SCS1 into the exact `(bas)`
requested property, checks the selected digest and architecture, and compares
typed readback with the separate complete expected array without normalization.
The selected digest and architecture must come from authenticated admission;
this component neither grants admission nor establishes kernel enforcement.

Checked-in public tests exercise the systemd adapters and their host-owned ports. Production
execution goes through the provider runtime and its admission path. There is no direct process
fallback.

`SystemdTransientUnitTransport` consumes that closed property bundle and calls
the generated systemd `StartTransientUnit` proxy with the fixed `fail` job mode
and no auxiliary units. It enables manager signals once per connection and
subscribes to `JobRemoved` before submission, accepts only the matching unit/job
pair with result `done`, resolves the unit object, and reads every requested
property through the generated typed service proxy.
The existing request verifier rejects any unequal complete readback. The
effective `RootImagePolicy` is recorded separately because it is manager-owned
state, not requested configuration or signature-admission evidence. The typed
result proves requested-state verification only. The separate `stop_job`, `kill_main` and
`force_kill` operations command only the deterministic attempt unit through
typed systemd D-Bus. `kill_main` signals the main process only and is the
deadline and protocol-failure kill: the stop-post helper that holds the unit
for the terminal capture is the control process and survives it, and the
unit's `KillSignal=SIGKILL` stop pass kills every other process at once.
`force_kill` signals every process of the unit and is the abort, shutdown and
drop-guard kill; restart reconciliation also uses it, with the cgroup kill, to
retire a previous runtime's unit still held in `stop-post`; cancellation
requests a stop instead. `kill_main` fails when the unit has no main process left, which the caller treats as an unacknowledged
kill and so fails closed. Stop uses `replace` mode so a queued start job cannot
block cleanup; start retains `fail` mode. A completed stop job or acknowledged
SIGKILL is not proof that the unit or cgroup is absent. The separate cgroup
observer can verify process emptiness, but not complete cleanup. The bounded
`execute` orchestration and the launcher readiness/release barrier are implemented below. The
provider runtime performs restart reconciliation before opening admission.

`wait_for_attempt_unit_absence` queries the exact attempt name with typed
`GetUnit` until systemd reports `org.freedesktop.systemd1.NoSuchUnit`, under
one caller-supplied absolute deadline. A loaded object, including an inactive
or failed unit, keeps waiting; all other errors reject. The sealed result is
only a point-in-time manager observation. It does not fence later starts or
prove process/resource absence, authorize unmount or intent deletion, or reopen
admission. The runtime keeps admission closed until reconciliation completes.

`stop_attempt_unit` joins the retained cgroup's bounded stop/grace/escalation
with exact-name unit removal. After kernel process emptiness, it resets only
that unit's failed state so systemd can collect it, waits for fresh `GetUnit`
absence, and rechecks the retained cgroup identity and emptiness. The process
shutdown budget must leave time before one absolute final deadline. Reset
acknowledgement, including `NoSuchUnit`, cannot substitute for the fresh query.
The lifecycle controller retains exclusive ownership and captures terminal
systemd state before teardown, since unloading discards that state. The sealed
joint observation proves neither a later-start fence nor complete resource
cleanup. The lifecycle controller and restart reconciliation own those steps.

`VerifiedRootMount::detach` consumes the retained mount, rechecks the exact
durable directory record and private parent identities, then repeats the
mount/image readback and requires the original mount node, device-mapper UUID,
loop name and each device's `(major:minor, diskseq)` before detaching by
descriptor. Sysfs identity reads bracket each device sample, and both loop
slave observations must name the same generation. These generations apply only
within one kernel boot. Pre-launch rechecks retain the
same identities, even if substituted devices could satisfy the admitted image.
The lifecycle controller must exclusively own the attempt and
finish unit/process shutdown first. Cleanup needs no renewed execution
admission. A failure preserves intent and quarantines new registry commits;
successful cleanup never clears an existing quarantine. The controller closes
its other image/mount references before calling asynchronous `detach`, and
supplies the original absolute cleanup deadline, including preceding shutdown.
After lazy detachment, the owned mount descriptor closes before fresh sysfs
checks prove both original block generations ended. A missing whole-device
index or coherent later diskseq can prove disappearance; missing attributes,
unavailable sysfs, malformed evidence and backwards generations cannot. Other
held references delay removal and exhaust the same deadline. Errors, timeout
and cancellation (even before the first poll) quarantine the owner. Intent and
directories remain; success grants no lifecycle, intent-deletion or admission
authority. Unit tests reuse the attachment kernel port and fixtures. The separate QEMU evidence
guest checks the mounted-host path.

`PreparedAttemptDirectory::remove_unmounted` consumes the held directory
ownership, rechecks its durable identity record and empty unmounted tree, then
removes only its exact root and attempt directories through held parent
descriptors. Each parent is synchronized after removal. Unexpected attempt
children reject before either directory is removed. The lifecycle controller
retains exclusive ownership and stops the unit and unmounts the root first.
The durable intent remains unchanged for later full reconciliation. Read-only
recovery inventory recognizes the root-removed/attempt-present crash frontier,
while every surviving directory must match its recorded identity. This stage
does not prove other resource absence or reopen admission. Restart reconciliation performs the
remaining cleanup before it opens admission.

`SystemdServiceLimits` accepts the complete ordered, already authorized ELM1
limit set and compiles IDs 0–6 into the seven exact systemd service properties:
`MemoryMax`, `MemorySwapMax`, `TasksMax`, `CPUQuotaPerSecUSec`,
`RuntimeMaxUSec`, `LimitNOFILE`, and `LimitFSIZE`. The watchdog value is
converted from milliseconds to microseconds with overflow rejection. Values
that pinned systemd cannot represent as exact finite ceilings fail before
submission; the generated service proxy then reads back each typed `t` value.
This is requested-state verification, not ELM1 authentication or proof that the
kernel enforced the effective limit. Provider admission and kernel enforcement are separate
checks; the runtime's evidence path reports observed values.

`MountfsdImageActivator` is the private `ImageActivator` transport. It connects only to
`/run/systemd/io.systemd.MountFileSystem`,
requires a root peer, and performs one `MountImage` call per connection: the
held image descriptor travels as index 0 with the fixed read-only,
non-interactive `root=signed+erofs:=absent` request, and the reply must return
exactly one root mount descriptor in the same transaction. zlink frames the
call, but this crate supplies the socket. Every receive requests
`MSG_CMSG_CLOEXEC`, verifies `FD_CLOEXEC`, rejects ancillary truncation,
credentials and descriptors in more than one read, and bounds the reply to one
NUL-terminated message. zlink also rejects descriptors that arrive after the
start of the reply was already read. The captured bytes are then parsed under a closed
systemd v260.2 schema. Under ported v260.2 `image_policy_equivalent()` rules,
the effective image policy must be equivalent to the request or, because
v260.2 intersects it with a default that carries no filesystem flags, to the
request with only its filesystem flags removed. EROFS stays enforced by the SIM1 precheck, the
reply's `fileSystemType` and kernel readback. Every rejection closes all
received descriptors. The result is a quarantined root mount, not proof of the
image, the mount or its dm-verity identity.

`ActivationImage`'s only constructor is
`ActivationImage::from_admission(&HeldImageAdmission)`. It duplicates exactly
the held image admitted by the host, close-on-exec, and takes the root partition
and architecture from the same SIM1, so no caller can activate an unadmitted
descriptor.

`activate_admitted_root(&HeldImageAdmission, &PreparedAttemptDirectory)`
composes the attempt:

- It requires the kernel command line to carry the one plain
  `systemd.allow_userspace_verity=0` word; otherwise it
  returns host feature unavailable before mountfsd is called.
- It bounds the connection and the `MountImage` call to 60 s each.
- It attaches the sealed root mount by descriptor onto the held attempt root
  and makes it private.
- It reads the mount back by descriptor: path, mountinfo, EROFS and
  read-only, the dm-verity device and its loop partitions, and the loop
  backing identity. It then re-admits the held image.
- Any failure after attachment detaches the mount.

The provider does not verify the live dm-verity table during activation. The QEMU evidence guest
records that state separately. Restart reconciliation handles lifecycle cleanup.

With the `test-support` feature, the `packaged_conformance` module and the
`pos-sandboxd-conformance` binary drive this path in the QEMU evidence
guest only (`deploy/nixos/qemu-evidence`). The binary stages the dev/test
installation around one image, admits it, registers and prepares one attempt,
and calls `activate_admitted_root`. While its standard input stays open, it
holds the mounted root so the guest can record the live kernel state. It then
detaches the root and removes the directory. With `stage` as its first argument
the binary instead stages the installation around the real `pos-sandboxd`
provider binary, an SPI1 file and the runtime key file, with the five ceilings
(memory, tasks, attempt watchdog, output, work area) it is given as the
attempt's limits, none above the guest's fixed upper bounds (128 MiB, 256,
57.999 s, 1 MiB, 16 MiB), and holds it until its standard input closes, so that
the composed `provider-runtime` can run as the staged binary; it activates
nothing. The feature is never enabled in deployable builds.

`/work`, the sole writable mount, is requested as
`TemporaryFileSystem=/work:mode=1777,size=<ELM1 WorkBytes>,nosuid,nodev,noexec`
and read back as a typed `a(ss)` value. systemd mounts the tmpfs as root, so
without `mode=1777` its default `mode=0755` leaves it read-only to the dynamic
user that runs the adapter. A zero ceiling requests no mount at all, because
tmpfs reads `size=0` as unbounded. The image must provide the `/work`
directory, and the QEMU evidence collector records the effective mount.

`execute` composes one reserved, admitted attempt from its rechecked
root to its end. `AdmittedAttempt::from_entry` takes the facts of an
`AdmittedEntry` only together with the directory prepared for that attempt and
image. The attempt's planned mode must equal the admitted launch policy's. The
verified root is rechecked last, immediately before `StartTransientUnit`, and
must be the attempt's own root. After the typed unit is started and verified,
its cgroup is bound and an `ActiveAttempt` is recorded; the launcher barrier
(`LaunchBarrier`) then releases the adapter exactly once. Any failure after
the unit was submitted kills it, every start and bind is bounded by the
attempt watchdog, every termination call by a fixed 1 to 10 s bound, and
dropping the execution future after the submission spawns a best-effort kill
of the unit. A Local admission, namespace or channel of another
attempt, request, authority block, head, epoch or launch policy, or one that
plans an endpoint the launch policy does not allow, is refused before anything
is submitted. A proxy protocol failure kills the unit at once and the evidence
is kept; after a watchdog expiry the unit is killed while the proxy thread is
still being joined. The Local
network port owns its namespace, and the execute path removes it on every
path, serving or not, and at the normal end, reporting a removal that failed
as `network_removal` of the result. A failed removal leaves
the attempt's `cleanup.result` at 1 and quarantines the lifecycle. A
cancelled execution future drops its network without a report; the port's
slot quarantine is the record then. The unit host, the barrier and the Local
network are ports, so the composition is exercised without systemd.

- Local: the FD 3 socket pair is created with the attempt, and
  `piglor-host-service-v1` precedes `piglor-release-v1`. `CheckedLocal` is the
  only source of `BoundLocalProxy`, the `LocalProxyBinding` that `serve_proxy`
  in `pos-reference` requires; `ActiveAttempt` witnesses that the unit was
  started. `AdmittedAttempt::check_local` checks the grant's attempt, request,
  full authority block, heads and epochs, expected launch policy digest and
  planned endpoints against the admitted attempt and its launch policy, and
  the namespace's and the channel's attempt; the token carries the attempt it
  checked. The proxy serves on a blocking thread that the attempt watchdog
  closes. `NamespacedLocalNetwork` establishes the attempt's network
  namespace, veth pair and nftables firewall for exactly the admitted
  endpoints, in the lowest free slot of the installation's reserved range, and
  reads it all back before it returns; its connector opens each connection
  from a thread inside the namespace, and removing it removes the namespace
  and frees the slot. The provider runtime serves every Local attempt through
  it, with the admission its issued grant carries. The egress probe of
  restart reconciliation holds its own port instance over the same range: it
  runs at step 7, before admission opens, and a probe that faults there closes
  the runtime, which restarts, so the two instances never hold attempts at the
  same time. `FailClosedLocalNetwork` (test builds only) establishes none and
  refuses every connection.
- Replay: every captured exchange is resolved from the durable capture store
  before launch; a missing or mismatched capture is unavailable and nothing
  starts.
- Air-Gapped and Fork carry no network authority and no live descriptor.

The result carries the ordered NXT1 transcript digests for SPR1 and the proxy
termination for the SAU1 terminal classification. The evidence classifier signs and classifies
the result. A watchdog that
closed the channel is reported by `ServedProxy::watchdog_expired`, not by the
termination, which reads a closed channel as a clean close.

Each prepared directory owns one shared execution-start claim. Cloning or
reconstructing its admitted attempt does not create another execution owner.
`execute` consumes the claim before preparing resources and refuses subsequent
calls before touching the execution ports. Completion, refusal and cancellation
leave the claim spent; a retry needs a fresh planned, admitted attempt and
directory. This fences one live directory owner only. It does not provide
restart fencing, lease retention, complete teardown or admission reopening.
Dropping the unique prepared-directory owner also closes an unclaimed start
permission before its descriptors close. Surviving admitted handles and unpolled
executions cannot start afterward. This does not cancel an already claimed
execution or establish resource absence; intent remains available for recovery.

`ExecStart=` is requested as `a(sasb)`: the bind-mounted launcher at
`/.pigloros/release-launcher`, `launch-barrier` and one lowercase-hexadecimal
LPV1 argument, and read back as path, argument vector and ignore-failure flag. It is the only
requested `Exec*` property.
The provider root image must carry the mount points the unit mounts onto (`/dev`, `/proc`, `/sys`, `/run`, `/tmp`, `/var/tmp`, `/work`, `/home`, `/root`) as empty directories, and `/.pigloros/release-launcher` as an empty file: systemd cannot create a bind-mount point in a read-only erofs root, and the unit then fails mount namespacing.
`ProviderReleaseBarrier` is the production `LaunchBarrier`. Its `prepare`
operation checks the complete admitted attempt before handing over a descriptor,
and release checks the active attempt against that same record again.
The root recheck also returns the complete admitted context in its opaque
`CheckedRoot` proof. Both prelaunch execution and the final release check
reject a proof from another context, including a changed authority for the
same attempt ID.
Execution derives its syscall filter from the exact admitted SCS1; an execute
job cannot supply another independently validated allow-list.
The attempt also retains the SPM1-selected runtime key ID and authenticated
verifying key. The production barrier requires that ID from its signer and
verifies the produced signature under the admitted key before sending any
release; a key other than the admitted one cannot authorize execution.
`AdmittedAttempt` derives the launcher source, byte length, BLAKE3 digest and
device/inode from the authenticated SIC1 role-11 provider executable. Neither
the execute job nor barrier evidence can supply a separate path or digest.
Before the start the barrier
builds the LPV1 parameters (attempt, a nonce from `fresh_nonce`, SIM1, adapter
path and arguments, the expected FDL1 digest of the mode) and the
`SOCK_SEQPACKET` release channel. After the start it reads the unit's current
`MainPID` and `InvocationID` from the manager, observes `/proc/<MainPID>/exe`
itself through a held descriptor, checks its device/inode and length against
admitted evidence, and independently hashes those exact bytes. It bounds the
`ReadyV1` receive and the `ReleaseV1` send with socket timeouts recomputed from
the original attempt deadline. The signed absolute deadline is conservatively
translated by sampling `CLOCK_MONOTONIC` before the remaining `Instant` duration.
The original deadline is checked after the final identity recheck and after
sending the release. The blocking
receive, the recheck and the signed `ReleaseV1` send run under
`tokio::task::block_in_place`, so the barrier needs a multi-thread Tokio
runtime; a current-thread runtime or none is refused with
`BarrierError::RuntimeFlavor`, already when the launcher command is requested,
before any unit starts (a test fixes this requirement). The receive and the
`ReleaseV1` send are bounded by socket timeouts, because an outer deadline
cannot preempt a blocking call. After `ReadyV1` verifies, the last-moment
recheck reads `MainPID`, `InvocationID` and the launcher executable again and
refuses the release if any changed (`BarrierError::Refused` carries the typed
`RecheckRefusal`); a barrier releases at most once.
`AuthorityCheck` is the last-moment recheck: the caller's
`|| root.recheck(&directory, &entry)`, the cancellation flag the attempt
lifecycle sets, and the observed readback-set digest behind `ObservedReadback`.

The release barrier does not build the observed readback-set digest; its caller supplies an
`ObservedReadback`. The composition root supplies the adapter's mount and inode identity in
`BarrierEvidence`. The attempt lifecycle supplies the cancellation flag. The barrier also does not
provide adapter stdin or stdout transport. The provider runtime composes the Local network and its
orphan sweep with restart reconciliation before it opens admission.
`AdmittedAttempt::check_local` binds an admission against the launch-policy
view and the authority heads the attempt was admitted with; that the recheck
closure belongs to the same admitted entry is the caller's contract
(`VerifiedRootMount::recheck` enforces it for its own entry). Authorization of
a Replay exchange set is the caller's: the report that supplies it is not
verified here. `tokio` gains its `rt` and `rt-multi-thread` features.

The provider never creates a local process: `connect_system` accepts only a
Unix-socket system-bus address (zbus's `unixexec` and `ibus` transports would
start one), and
`provider_process_creation_public` checks the provider's production sources
and manifests, because zbus receives system-bus descriptors without
`MSG_CMSG_CLOEXEC`.

## Launcher mode and release barrier

The package now builds one binary, `pos-sandboxd`, whose mode is chosen by
argv. One mode is `launch-barrier <lpv1-hex>`: the Sandbox Release Launcher,
started by the provider as the transient unit's main process. It
adopts the descriptors systemd passes (`sd-listen-fds`), validates their names,
types, count, order and the absence of any other open descriptor, accepts the
release channel only from the peer whose `SO_PEERPIDFD` has the provider's
pidfs identity recorded in LPV1 (the provider's uid and pid are not visible in
the unit's namespaces; the check needs pidfs inodes, Linux 6.9 or later, and
refuses a kernel where the launcher's own pidfd has the same identity; a provider
that runs as pid 1, for example in a container, always refuses by design,
because its identity cannot differ from pid 1's),
opens and hashes the adapter beneath the activated root, sends one `ReadyV1` with
`SCM_CREDENTIALS`, waits for one `ReleaseV1` (attempt, nonce, `ReadyV1` digest
and monotonic deadline), closes the release channel and replaces its process
image with the held adapter descriptor through `nix`'s safe `execveat`
wrapper (`src/launcher/exec.rs`, the only file allowed to name it). Any other
outcome, including EOF, ends the process without running adapter bytes.
The launcher's standard error is `/dev/null` in the unit, so its exit status is
the trace of why it did not run the adapter. Each closed failure has its own
status (`launcher::failure_status`): 64 launch parameters not a valid LPV1, 65
launch environment invalid, 66 inherited descriptor layout invalid, 67 release
channel peer not the provider, 68 adapter not a regular file, 69 launcher or
adapter identity unreadable, 70 `ReadyV1` not sent, 71 `ReleaseV1` not received,
72 `ReleaseV1` rejected, 73 adapter exec failed, 74 adapter ELF header
unreadable, 75 adapter not a 64-bit little-endian ELF executable for this
architecture, and 100 plus the Linux error number when the adapter could not be
opened beneath the root and the number is in 1 through 133 (102 is a missing
adapter). An open failure with no supported error number exits 100. Any other
mode failure exits 1 and a usage error 2.

The launcher code path never calls admission or the verifier (a hosted source
test enforces it). CI builds the binary for `x86_64` and `aarch64`
`unknown-linux-musl` and requires no `PT_INTERP` and no dynamic section. The
launcher's final exec creates no process.

## Provider runtime mode

The other mode is `provider-runtime`, the provider daemon that the root
selector starts as its runtime unit. Before any socket
exists it binds its startup authority: SIC1, the `/proc/self/exe`
self-binding, SPI1, the slot count and the runtime key. It then binds both
SIC1 endpoints under the R11 §6 rules (no endpoint under
`/run/pigloros/sandbox`, no pre-existing node, a UID 0 leaf of mode `0600`),
sends `READY=1` as one datagram to `NOTIFY_SOCKET`, and serves in state
`Starting`. `describe` gets the signed SDY1 of the startup authority; every
other operation gets a signed SPE1 `11` once it passes validation precedence
steps 1 to 6. The runtime answers root control connections through its RCC1/RCU1 revocation
responder. It runs restart reconciliation before opening admission. Startup errors keep admission
closed. The mode reads `NOTIFY_SOCKET` for service readiness.

`release_after_ready` is the provider half: it accepts one `ReadyV1` only from
the unit's `MainPID` (kernel `SCM_CREDENTIALS`) with every binding equal to
held or observed evidence, rechecks current authority through the
`ReleaseRecheck` port, and sends one `ReleaseV1` signed through
`RuntimeAttestationSigner` and verified under the admitted runtime key before
it is sent.

## Recovery peer mode

`recovery-peer <32 lowercase hex endpoint ID>` answers one RCC1/RCU1
exchange of a pending SIR1 after the root selector proved
the previous runtime terminated. It reads only the runtime key ID and public
key of SIR1's previous-provider binding (after checking the SIR1
self-digest), requires the SPI1 key file to hold that key, binds
`/run/pigloros/sandbox-selector-recovery/<id>.sock` under the R11 §6 rules,
sends `READY=1`, and accepts exactly one connection from a root peer. The
R11 §8 revocation responder answers it with `AuthorityResolution::Recovery`.
The attempt state is empty only when the registry, under its exclusive
`flock`, holds nothing but the activation marker (no committed intent and no
temporary record); the lock is released before RCA1 is
written. The peer exits after server EOF or on any failure, with no
registry write, no system-bus or mountfsd call and no process creation.

The root selector's recovery operation starts it (R12 §6, §7.3). Through
`SystemdProviderLifecycle` the selector first stops the SIR1 runtime unit,
proves no other provider unit loaded, and runs the cleanup part of restart
reconciliation (`reconcile_cleanup`, never the egress probe), releasing the
registry lock before it returns. It then starts
`pigloros-provider-recovery-<hex(recovery-lifecycle-scope-id)>.service` as
`[<previous provider binary>, recovery-peer, <hex endpoint ID>]` with
`TimeoutStartUSec=5s` and `RuntimeMaxUSec=10.1s`, checks the main process
against the kernel, runs the 100 ms exchange, and always stops the peer unit
and removes the exact leaf within 5 s. Only then does it publish the next
SIC1 and remove SIR1.

## Local attempt namespaces

The Local network is built in-process over netlink: `netlink-packet-route`,
`netlink-packet-netfilter` and
`netlink-packet-core` encode and decode, rustix carries the sockets, and no
process is created. Each attempt namespace is created by a dedicated thread
that unshares its network namespace and is pinned by a bind mount under
`/run/netns/piglor-<attempt>`; the veth pair is `piglor-h<slot>` on the host
and `piglor-n<slot>` inside. The namespace holds one `inet piglor_attempt`
table whose chains drop everything except TCP to the admitted endpoints,
return traffic and neighbour discovery with the host end.

Kernel requirements: network namespaces (`CONFIG_NET_NS`), veth
(`CONFIG_VETH`), nf_tables with the `inet` family, the `meta`, `payload`,
`bitwise`, `cmp`, `immediate` and `ct` expressions (`CONFIG_NF_TABLES`,
`CONFIG_NF_TABLES_INET`, `CONFIG_NFT_CT`) and conntrack, and IPv6. The
provider needs `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` and a writable `/run/netns`.
The host must set `net.core.fb_tunnels_only_for_init_net` to at least 1
so that the kernel creates no fallback tunnel devices
(`sit0`, `tunl0`, `gre0`, ...) in new namespaces when the `sit`, `ipip`,
`ip_gre`, `ip6_tunnel` or `ip_vti` modules are loaded: the attempt read-back
accepts only the loopback and the attempt's veth end, and every unit's
`PrivateNetwork=true` namespace, in every execution mode, must hold only `lo`
and no route off `lo`. `deploy/sysctl.d/60-piglor-sandbox.conf` sets the value.
The QEMU evidence guest installs this drop-in through
`deploy/nixos/qemu-evidence/guest.nix`; other deployments must install it before
starting the provider. The runtime reads the sysctl at
startup, before it connects the bus, and exits without binding its sockets
(admission closed) when the value is below 1 or cannot be read. After
`ReadyV1`, the first kernel observation enters the unit's retained `ns/net`
descriptor and reads its links and main table; any other link, any route off
`lo` (a blackhole, prohibit or unreachable route counts), or a failed read is
KOE1 status 2. At the release recheck a transport failure is barrier failure 6
and a changed namespace is 7.

A Local attempt's KOE1 also carries `network-readback`: the attempt namespace's
nsfs identity (read from the descriptor the
proxy holds, and checked again through its pin), both namespace ids, the veth
pair with its addresses and routes, the firewall generation and chains
(`NFT_MSG_GETGEN` brackets the read, at most three reads), and the attempt's own
slice of the host table `inet piglor_sandbox` (read under the host change
lock). The read must verify exactly against what the attempt was installed
with. A transport failure (a socket error other than a missing object, a
receive timeout, a failed `setns`, three torn reads, the release deadline) and
a change (a missing or re-pinned namespace, a mismatch, anything else) are both
KOE1 status 2 at the first observation; at the release recheck the first is
barrier failure 6 and the second is 7. A Local attempt is never released
without its network (`BarrierError::LocalNetworkMissing`).

Host egress is IPv4 only:
an IPv6 endpoint is admitted only when it is an address of the host itself,
and the provider changes no IPv6 setting. The provider owns one host table,
`inet piglor_sandbox`: its `forward` chain (filter, policy accept, so other
host traffic is untouched) jumps from each attempt's `piglor-h<slot>` end to
that attempt's own chain, which accepts TCP to exactly its endpoints, and
then drops anything else from any `piglor-h*` end; its `postrouting` chain
(nat) masquerades exactly that traffic. IPv4 forwarding is turned on only for
the devices attempt traffic enters by: each attempt's veth end and the device
each off-host endpoint's replies return on, and only where it is off: a
device that already forwards is never written to. The provider records each
egress device it turns forwarding on for under
`/run/pigloros/sandbox/egress-forwarding` before turning it on, and turns it
back off when the last attempt using it leaves. The table and the forwarding
are read back after every change. Restart reconciliation first restores every
recorded device, and only then deletes the table, whose rule drops unmatched
sandbox traffic, with the other orphaned state; if a device cannot be
restored, the table stays and the sweep fails. The provider never reads another table for
policy and never changes one.

`NamespacedLocalNetwork::probe_egress` proves that forwarded sandbox traffic
passes the host. Restart reconciliation (`reconcile_restart`) runs it
through `LocalEgressProbe` while admission is still closed: after every
attempt unit is gone, still-mounted roots are detached and the orphan sweep
has removed the previous runtime's namespaces, veth ends, host table and
recorded forwarding, and before the device proofs and the registry removal
that let admission reopen. Any probe error, or a probe still running at the
reconciliation deadline, keeps admission closed and keeps every record. A
probe whose own attempt network could not be removed leaves the port
quarantined and fails too, as does any probe while the port is quarantined.
Only one probe runs at a time: a probe that outlives the deadline keeps
running on the blocking pool, and every further probe fails until it ends.
It takes the installation-configured `EgressProbe`: an IPv4 /30 and the
target's port. `EgressProbe::new` refuses a network that is not a /30's
network address, a /30 in `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` or
`224.0.0.0/3`, and port zero. It accepts any other range, including other
special-purpose space such as `192.0.0.0/24` and the documentation and
benchmarking ranges. The probe also refuses a /30 that overlaps the attempt
range or any host address or route. The probe establishes a real attempt
network for a reserved probe attempt whose one endpoint is a target
namespace behind the host on its own veth pair (`piglor-t0`), connects, and
requires the connection to arrive from the host's address, so forwarding and
masquerade both work. Every failure is an error: an absent or
ineffective property closes admission). The probe removes everything it
made, and the restart sweep removes `piglor-t0` and the probe's namespaces
by name. Because its target sits behind a veth pair rather than the host's
real uplink, a rule that drops only traffic leaving by one particular uplink
is not detected; the requirement below still forbids it.

Installation requirement: no other host firewall (Docker's, ufw's, an
`iptables` FORWARD policy of DROP) may drop forwarded traffic from the
`piglor-h*` ends to the authenticated endpoints or its replies. Host egress
additionally needs nf_tables NAT (`CONFIG_NFT_NAT`, `CONFIG_NFT_MASQ`,
`CONFIG_NF_NAT`).

The privileged tests run in `scripts/run-isolated-with-net-admin-test.sh`,
which adds exactly `NET_ADMIN` and `SYS_ADMIN` to an isolated container
without network, and drops Docker's AppArmor profile only for the tests that
pin namespaces.
