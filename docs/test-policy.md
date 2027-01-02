# Test & coverage policy

Shared reference for humans and agents.

## Rules

1. Prefer not adding `#[ignore]`. If present, CI still runs it via `--include-ignored`.
2. **Never** put `coverage(off)` on production code — only on `#[test]` / `#[tokio::test]` or inside `#[cfg(test)]`.
3. Prefer deleting/simplifying unhittable branches over exemptions.
4. Do not use rustdoc ` ```ignore ` fences — use ` ```text ` or a real doctest.
5. Pull requests recognized as documentation-only by `.github/rust-scope.yml` skip Rust test, coverage, and cargo-crap jobs; Rust-affecting changes retain those gates.
6. On a Rust-affecting pull request whose changes all lie inside workspace member directories, `test-shard`, doctests, `feature-matrix`, `clippy`, `rustdoc` and the ASan archive and shards run only the members the change can affect (`scripts/affected_packages.py`; see [How CI chooses its scope](../CONTRIBUTING.md#affected-package-scope-phase-1)). Coverage, cargo-crap and mutation keep the whole workspace, and pushes to `main`, scheduled and manual runs and Trunk merge-queue test pull requests run the whole workspace in every job they run (a push whose tree the merge queue already tested runs [only the publishing jobs](../CONTRIBUTING.md#pushes-to-main-that-the-merge-queue-already-tested)). Every selected test still runs exactly once across the shards; only a scoped selection lets a shard or ASan partition run no test. The `clippy` job's lint of the separate fuzz workspace is never scoped.
7. A push to a draft pull request runs only the [quick checks](../CONTRIBUTING.md#draft-pull-requests-run-the-quick-checks): coverage, cargo-crap, mutation, ASan, CodeQL, the owner lanes, the QEMU evidence lanes and the fuzz targets wait until the pull request is marked ready. No gate changes for a ready pull request. A draft leaves the required `ci-gate`, `diff mutation testing` and `CodeQL (Rust)` pending, so it cannot merge.
8. A pull request that changes an input of a [QEMU guest lane](../CONTRIBUTING.md#qemu-guest-lanes) cannot merge until that lane succeeds: `ci-gate` requires it. `ci-gate` accepts a skipped lane only when the pull request is out of its scope.

## Enforcement

| Layer | Tool | Notes |
|---|---|---|
| Attrs / doctests | Trunk `rust-test-policy` | `coverage(off)` test-only; bans ` ```ignore ` |
| Git hooks | Versioned `.githooks/pre-commit` runs `cargo fmt --check`, the full Trunk check of the staged changes (every enabled linter and formatter, including `rust-test-policy`; check-only), a staged lockfile check for manifest changes (`cargo update --workspace` on the staged tree must leave `Cargo.lock` and `fuzz/Cargo.lock` unchanged; a newer release alone does not fail it), and targeted Clippy without the incremental cache, which would fill several gigabytes in every worktree; versioned `.githooks/pre-push` runs the full Trunk check over the pushed commits | Run once per clone: `git config core.hooksPath .githooks`. A commit or merge may skip `pre-commit`, because CI repeats its checks |
| Lint and lockfiles | CI: `clippy` (pedantic, warnings denied, on the workspace and on `fuzz/Cargo.toml`); `pinned-dependencies` runs `scripts/check_staged_lockfiles.sh` on `Cargo.lock` and `fuzz/Cargo.lock` | The same lockfile script as `pre-commit`; a newer release alone does not fail it |
| Runtime | CI: `cargo nextest run --run-ignored all` in three `--partition slice:k/3` shards plus `cargo test --doc -- --include-ignored`; locally `cargo test -- --include-ignored` | Ignored tests still execute |
| Summary check | `scripts/assert-no-ignored-in-test-summary.sh` | Matches libtest `test result:` and nextest `Summary` lines only (no log prose FP); outside `--partitioned=N` mode fails on any ignored or skipped test or a missing summary; `--partitioned=N` instead proves the N shards ran every test exactly once (partitioning itself causes skips) |
| Coverage | `cargo llvm-cov nextest` with `--run-ignored all` + `covgate` | At least 99% lines + 99% regions for the whole workspace and new/changed Rust code |
| Change risk | `cargo-crap` over the hosted LCOV report | Existing function scores must not regress; new functions must score at most 30 for Rust-affecting changes |
| Dependencies | **cargo-deny** | Crates/licenses/advisories/sources only |

## Rust toolchain installation

Every workflow sets `RUSTUP_AUTO_INSTALL: "0"` in its top-level `env`, so
rustup does not download a toolchain or component as a side effect of another
command that inherits that environment. A command that clears it, such as the
`env -i` in `scripts/package-reference-evaluator.sh`, has to set it again; no
test finds a new one. The image builder in `Dockerfile` sets it too. A job that
uses Rust installs the toolchain in its own step and names there each component
and target it needs; the component list in `rust-toolchain.toml` is not applied
in CI. A missing toolchain or component fails with rustup's own message.
`scripts/test_rustup_auto_install_policy.py` keeps the setting in place.

## Mutation baseline policy

Every mutation-relevant run also executes `mutation-canary` alongside the
baseline. It creates a temporary crate with the repository's stable toolchain
pin, weakens a test assertion, and requires cargo-mutants to report the
expected survivor as `MISSED`. This is a recurring regression guard for the
mutation evidence path. The initial hosted run (46118791975) used 22 runner
seconds. Runner time is incurred once per mutation-relevant run.

`mutation-baseline` runs beside the diff-mutation shards and must pass the full
unmutated workspace with all features, the locked dependency graph, and the
same pinned nightly and libtest arguments as the shards. It runs in two parts,
because one job came too close to its limit: `apps` names the packages with the
application, Wasm and game dependencies, and `rest` is the workspace without
them, so a new package is tested without an edit. Cargo's nightly workspace
feature unification gives each part the features a whole-workspace build
resolves. The policy test runs the job's script and requires every workspace
package, with all its targets, in exactly one part. The workflow sets
`RUSTUP_TOOLCHAIN` explicitly: installing nightly alone does not override
`rust-toolchain.toml`. A successful stable core test run cannot prove that
nightly-only harness arguments work.

`mutation-plan` lists the diff's mutants without building, with the shards' own
selection arguments, cuts each package's mutants into equal slices, each taking
every nth mutant (round-robin) so that a file whose mutants are all slow to test
is spread over them, and spreads the slices over at most twenty-four shards,
counting each run's build and baseline as six mutants, and a `piglor-gateway`
mutant, whose suite is slow, as four. It cuts the heaviest slice further while
that lightens the heaviest
shard, but never a slice of ten mutants or fewer. It plans none only when cargo-mutants reports that
the diff selects no mutant; any other unexpected output fails the job. Each
shard lists the mutants again, and each of its packages alone, and rejects a
plan it cannot reproduce. Every run mutates one package: its baseline shares the
240-second test limit with each mutant, so it must test no more than they do.
Every run must use `--baseline run`
to prove its own unmutated scratch copy before testing mutations. A fixture
missing only from the copied tree must fail the baseline rather than count as
a caught mutant. The aggregate gate requires the plan, the shared baseline, the
canary, and every planned shard. Manual workflow dispatch has the same requirement. The
baseline parts each have the normal test job's 30-minute limit. Mutant test limits
are 240 seconds, build limits are 600 seconds, and the shard watchdog is 60
minutes. The test limit also bounds each run's unmutated baseline, and
pos-store's suite takes about 120
seconds or more (mutation run 44010869119 timed out its baseline at the former
120-second limit). `scripts/test_mutation_workflow_policy.py`
locks this dependency and exercises failed, cancelled, missing and skipped
results against the actual fan-in shell. Harness startup failures are not
evidence that a mutation was caught.

## Coverage attribution policy

The 99% line / 99% region floor allows for LLVM coverage regions that cannot be
mapped to a source line or segment after a fresh non-root run. It is a
reporting-tolerance only: all tests still run with `--include-ignored`, and
`coverage(off)` remains test-only. Do not use the allowance to exempt
production code or avoid writing a reachable behavior test.

The same coverage job runs `covgate` 0.2.0 against the exact pull-request base
(or the previous commit on a push). Its checked-in configuration applies the
same 99% line and 99% region thresholds to changed production Rust files under
`**/src/**/*.rs`, except `crates/pos-owner-bridge-windows`, which is excluded from
the root gate. That crate has its own thresholds (99% lines and regions for `src`
outside `src/ffi`, 95% lines and 80% regions for `src/ffi`) in its crate-local
`covgate.toml`, read by the Windows-only `owner-bridge-windows` CI job, so
the Linux coverage job intentionally does not evaluate them.

That job runs on every push to `main` and on pull requests whose changes touch
the paths in the `owner_windows` filter of `.github/rust-scope.yml` (the owner
crates, `pos-crypto`, `fixtures/owner-bridge`, workspace manifests, toolchain
and root Cargo, lint, format and coverage configuration, the workflows and the
scripts the lane or its consumers run), read from the trusted base revision.
Failed detection, a base revision without that filter, a pull request at the
3000-file listing limit, any renamed file, or a failure to list renames runs
it. Only `cargo-crap` waits for the lane, and `ci-gate` requires both results
directly; the standard stage, mutation and ASan never wait for it, so a failed lane
does not hide or delay their findings. When a pull
request skips it, `cargo-crap` scores the Linux LCOV alone and hides only
`crates/pos-owner-bridge-windows` from scoring and from the trusted baseline;
`ci-gate` requires the lane's success whenever it is in scope.

The Windows lane has two blocking jobs that run side by side. The coverage job
runs the complete native test suite once under coverage instrumentation, with no
test-exclusion filters; its readiness fixture drives 4 workers x 5 real
ceremonies, which reaches the same code. The `readiness-soak` job runs that
fixture uninstrumented with the full 4 workers x 250 = 1,000 real ceremonies.
It fails if the fixture is renamed away. Under instrumentation the soak alone
took about 40 minutes and pushed slow runners past the 65-minute step limit.
The fixture refuses to run without `OWNER_BRIDGE_READINESS_RUNS_PER_WORKER`.
Portable bridge and owner executable tests run separately, along with native
doctests. The retained runtime is prepared before these tests.

`covgate` reads the detailed LLVM JSON report produced by the completed
`cargo llvm-cov` run, so the diff gate and repository-wide gate use the same test
execution and native coverage data. Install the local tool with:

```bash
cargo install covgate --version 0.2.0 --locked
```

Then reproduce the gate against the exact pull-request base with:

```bash
DIFF_COVERAGE_BASE=<pull-request-base-sha> ./scripts/ci.sh
```

`covgate` resolves the supplied base against the current worktree, so local
staged and unstaged tracked production-Rust edits use the same scope as CI.

## Integration-test programs

Cargo builds every file in `tests/` as its own program and links each one with
the crate and its dependencies. A crate may instead set `autotests = false` and
build them as modules of one program, `tests/suite.rs`, as `pos-core` does.
Add a new test file of such a crate to `suite.rs`, and put `#[cfg(feature = "…")]`
on the module when it needs a feature. A file keeps its own `[[test]]` entry only
when it needs its own process setup or when CI runs it by name.
`scripts/check_test_suites.py` fails when a test file is in neither.

## Change-risk policy

For Rust-affecting changes, the hosted coverage job publishes its completed
LCOV report to a separate, required `cargo-crap` check running pinned v0.2.2.
Documentation-only pull requests skip both jobs. The verdict uses zero
tool tolerance and treats one IEEE-754 representation step (one ULP) as
numerical equality; every larger score increase fails, including increases on
moved functions. Every new function must score at most 30. Standard Cargo
integration-test, benchmark, and example targets are excluded with crate-relative
`tests/**`, `benches/**`, and `examples/**` patterns; their execution still
contributes coverage to production code.

Sources compiled only under `cfg(test)` are not scored either: coverage leaves
them out, so the pessimistic policy would read them as untested code.
`scripts/cargo_crap_test_sources.py` derives them in the job by following the
`mod` items of every target that `cargo metadata` reports. A source is left out
only when every way to it passes through `#[cfg(test)]` (or a condition that
requires `test`, such as `all(test, ...)`); `any(test, feature = "...")` does
not, a file that production also reaches stays scored, and a file name alone
means nothing. A source no target reaches stays scored and is reported.

Macros are read conservatively: a `#[cfg(test)]` written inside macro tokens
proves nothing, so a file that a `mod` item, an `include!` or a bare name in a
macro's arguments may pull in stays scored. The step fails, with the file and
the change to make, only for what could hide a production use: `mod $name;` in
a macro outside test code, an `include!` there whose argument is neither a
string literal nor under `OUT_DIR`, a non-literal `#[path]`, a conditional
`#[path]` on an inline module, a `#[$...]` attribute on a `mod` in a macro, a
path written with escapes, and source the script cannot read. A bare name counts
only when a macro's arguments are nothing but names, commas and semicolons, and
each file kept that way alone is reported. A module declared by a dependency's
macro or a procedural macro is not seen, nor is one whose `mod` item a macro
assembles from tokens passed to it (`$keyword $name`, or `paste`).

Each derived source is passed as a repository-relative `--allow` path, so a
namesake in another package stays scored, and the same list is removed from the
trusted baseline. An exception the rule cannot prove goes in that script's
`REVIEWED_SOURCES` with its reason; its tests and
`scripts/check_cargo_crap_ci_policy.py` refuse any other exclusion. All test
cases still execute in the workspace test run. Repository `.cargo-crap.toml`
files are prohibited so a change cannot suppress or truncate the report.

Each successful `main` cargo-crap job publishes a 90-day baseline artifact named
for its exact commit. The job starts as soon as hosted coverage (and the native
lane, when in scope) succeeds, without waiting for the other core jobs, so the
baseline appears as early as possible. A pull request downloads the artifact
for its base SHA, so newly merged functions become existing baseline entries on
the next change. While `main`'s run for that base is still working, the pull
request job polls for up to 30 minutes. It trusts only an unexpired artifact
attached to the exact commit on the repository's `main` branch. The aggregate
`main` gate remains responsible for keeping `main` green. If the base never
gets a baseline within that bound, the job uses the baseline of the nearest
first-parent `main` ancestor among the 30 commits before it; a function `main`
improved after that ancestor may then regrow up to its ancestor score, which
the owner accepted. With no trusted baseline in that window, the job fails
closed (pull requests that change no Rust, Cargo or toolchain input bootstrap
instead). A failed core job other than `coverage` does not stop
cargo-crap from running; `ci-gate` still fails on it.

PR #58 has one explicit initialization exception for pre-gate base
`45bdac85b29d273573583f846ba7acd2b3a12573`: only when no Rust, Cargo, toolchain,
or cargo-crap configuration input changed may the hosted job generate the
baseline directly from the same LCOV artifact. No other base SHA can use this
path. The gate treats missing coverage pessimistically and bounds source
analysis to two threads.

## Hardware-dependent startup

Portable unit and coverage jobs must not require a physical GPU, display server,
audio device, or other host hardware. Tests still execute the public startup
path, but hardware adapters must use the framework's supported headless or
no-device configuration under `cfg(test)`. This is not a skipped test or a
coverage exemption: production code remains instrumented, the package/build
gate compiles the production adapter, and a real-device integration gate must
exercise behavior where CI can provide that device.

For the Bevy world client, unit/coverage builds retain `DefaultPlugins` while
using Bevy's documented no-renderer `WgpuSettings { backends: None }` setup and
disabling Winit. The optimized WASM package gate compiles the full production
renderer, and browser parity executes in real headless Chrome. Native GPU
device creation itself is not portable on GitHub's hosted GPU-less runners.

## Resource-intensive sanitizer jobs

The complete workspace ASan gate retains all features and test targets. The
standard-stage `asan-build` job compiles the selected test targets once with
`cargo nextest archive`, then uploads four archives. Three split the tests
outside `pos-conformance` between `remainder-1`, `remainder-2` and
`remainder-3`, and the fourth holds the filtered `pos-conformance` binaries;
five conformance shards download it. Every shard runs without compiling. The
`bundle-coverage` and two `bundle-public` shards run the `pos-conformance`
bundle integration targets independently. The `moat-proof` shard runs the slow
moat integration target independently. The separate `conformance-remainder` shard runs every other
`pos-conformance` target by excluding only the three targets assigned to the
dedicated bundle and moat shards. Newly added conformance targets therefore
join the remainder automatically rather than requiring an allowlist update.

`remainder-1` holds `pos-core`, `pos-runtime`, `pos-sandboxd` and `pos-store`.
`remainder-3` holds `pos-resident-keys` and `pos-crypto`. The `remainder-2`
filterset is written as the complement of those two lists and `pos-conformance`,
so each test is in exactly one archive and a new package joins `remainder-2`
without any edit. Each shard downloads and unpacks only the archive it runs, and
passes no filterset or partition of its own. A package selection that leaves a
filterset empty produces an archive without test binaries, which
`--no-tests=pass` accepts. The `remainder-1` list was chosen to balance transfer
against test time: in the earlier two-way split, its four packages took about
half of the remainder's test time and a small part of its archive bytes.

`remainder-3` was later split out of `remainder-2` for test time. In hosted run
52244171875, before that split and at four threads, `remainder-2` ran 7,801
tests in 1,470 s of wall time. Summed per-test time in that shard was 2,536 s
for `pos-resident-keys` and 381 s for `pos-crypto`. The `remainder-2` job took
39 min and the `remainder-1` job 25 min.

Each shard runs four tests at once through the explicit cargo-nextest
`--test-threads 4` cap, one per vCPU of the hosted runner. The three remainder
shards are listed first in the matrix, so they are scheduled first under the
five-runner cap, while the last shards, including the short moat shard, wait.
The required `ci-gate` aggregate runs with `always()`
and succeeds only when the archive build and every shard succeed. Partitioning reduces wall-clock time; it does not remove a package,
feature, test target, sanitizer, or coverage requirement. ASan plus
`build-std` produces unusually large test-binary links; concurrent lld workers
can exhaust the runner's available resources and crash with `SIGBUS` before any
test executes. The archive build therefore compiles crates four at a time
(`CARGO_BUILD_JOBS=4`) while `scripts/asan/serial-link.sh` holds one lock
around every link, so at most one link runs at once. A hosted probe on the
4-core, 16 GB ubuntu-24.04 runner measured 1937 s fully serialized versus 861 s
with serialized links, peaking at 5.5 GB memory with about 54 GB disk free.

`-Z build-std` builds the standard library with the test profile, so without
optimization. The archive build therefore sets `opt-level = 1` for `std`,
`core`, `alloc`, `pos-core` and `pos-resident-keys`: the tests of the largest
key file took about 30% of the shard time. It sets `opt-level = 3` for
`pos-crypto`, because sealing and opening records is generic code compiled with
that crate's level, and at level 1 reading an 8 MiB record took longer than the
store's 2 s read limit on a loaded runner. The three project crates forbid
unsafe code, debug assertions and overflow checks stay on, and every other
workspace crate stays unoptimized. In one hosted run with those six crates,
`pos-crypto` included, at level 1, the build took about 20 minutes, as before,
and the slowest shard job 18 minutes; in three earlier full runs that job took
26 to 38. `opt-level = 1` for all crates, or for all outside libraries, more
than doubled the build to 43 or 44 minutes, so the job took longer.

Hosted measurements of the thread cap and the archive split, on the 4-vCPU,
16 GB ubuntu-24.04 runner, with one archive of all tests outside
`pos-conformance` (8,370 tests in each of two count partitions):

| Test threads, partition 2 of 2, same runner | Test time, Xeon 6975P-C | Test time, EPYC 9V45 |
| --- | --- | --- |
| 2 | 934 s, 901 s | 954 s, 958 s |
| 3 | 741 s | 806 s |
| 4 | 694 s, 694 s | 777 s, 824 s |

No test failed at any count, and the LSan report check passed. Two vCPUs share
a core, so four threads gain 14% to 25% rather than halving the time. Runs on
different runners vary by more than that, so compare thread counts only within
one runner.

Unpacking is bounded by disk writes: the 7.7 GB archive expands to 40.6 GB,
`zstd` alone decompresses it in 36 s, and extraction took between 2 and 4.5
minutes. Splitting the archive is what shortens it. Two alternatives were
measured and left out. A higher `zstd` level makes the archive 13% smaller at
level 9 but takes 242 s instead of 99 s to compress on the build runner.
Compressed debug sections halve the unpacked size without changing the
compressed one; they would need a linker flag and a new proof that the
sanitizer's reports still resolve.

With the earlier two-way split by package, before `remainder-3` existed, the
`remainder-1` archive was 1.0 GB and unpacked in 11 to 24 s; the `remainder-2`
archive was 6.6 GB and unpacked in 169 to 217 s. Four hosted runs of each shard
at four threads passed all 9,922 and 6,873 tests, with test times of 812 to
1,360 s and 745 to 940 s depending on the runner. Peak memory plus swap stayed
under 4.6 GB in the three of each that recorded it.

The ASan nextest commands pin cargo-nextest 0.9.146, disable user
configuration, and ignore any profile default filter. Repository
`.config/nextest.toml` is deliberately forbidden by the executable ASan policy:
it could otherwise add a filter or experimental execution wrapper outside the
reviewed shard command. Adding nextest configuration requires an explicit
policy-contract change and adversarial coverage first. Nextest also emits
successful test output at the end of each partition without indentation, so
the existing LSan report validator receives every printed suppression table.

The job uses the dated `nightly-2026-07-01` toolchain rather than a floating
nightly. The 2026-08-07 nightly (`rustc 1.99.0-nightly`) crashed its bundled
lld with `SIGBUS` both with concurrent links and after Cargo serialization,
before any test executed. The available pinned Rust 1.98 nightly candidate
makes the sanitizer toolchain reproducible and avoids silently adopting that
linker; a fresh remote run must still prove the candidate and complete gate.

The dated candidate reached a definitive hosted-runner failure annotation:
`No space left on device`. ASan did not report a product defect, and no test
failed. The pinned toolchain action already exported `CARGO_INCREMENTAL=0` in
the failed run, so the explicit step setting policy-locks existing behavior; it
is not credited as a new size reduction. The new candidate is the test profile's
`line-tables-only` debuginfo, which Cargo documents as retaining filename/line
backtraces without full type and variable metadata. This changes artifact size
only; sanitizer instrumentation, debug assertions, packages, features, test
targets, and execution scope remain.

`scripts/check_asan_ci_policy.py` enforces the exact archive-build job and
serial linker wrapper, shard matrix and filtersets, test-thread cap,
fail-closed aggregate, and complete ASan scope by parsing the workflow's
executable YAML semantics. On a pull request the archive and shards take the
affected-package selection, which defaults to `--workspace` for every other
event and for a missing scope output; a selection without `pos-conformance`
skips the five conformance-only shards explicitly. Adversarial fixtures prove that disabled/non-failing
steps, environment-based test runners, detached sanitizer flags, `--no-run`,
shell success overrides, skipped prerequisites, injected setup steps, and
test-skip arguments are rejected. The ASan job graph and pinned setup-step
sequence must match exactly, and each test step may contain only `name`, `env`,
and `run` so it cannot select a nested Cargo configuration.

### Controlled Bevy reflection metadata roots

ADR-018 authorizes exactly two anchored LeakSanitizer templates for Bevy
0.19's deliberate application-lifetime `GenericTypeCell` metadata caches:
`TypeInfo` and `TypePathComponent`. The suppression file may contain only
those two exact lines; a broader `GenericTypeCell<*>` wildcard is forbidden.
The production policy checker locks the file's exact bytes. Runtime output may
contain zero or more process-local suppression tables. Every emitted row must
match one approved template and have positive counters; repeated rows across
different process tables are aggregated only for diagnostics. Root and byte
counts are not cross-run invariants because LSan evaluates reachability and
records matched suppressions separately in each test process.

The complete workspace/all-features/all-test-target ASan scope and
`detect_leaks=1` remain unchanged across the eight shards. A separate 1,234-byte
intentional leak runs under the same sanitizer, symbolizer, suppression file,
and options; it must exit nonzero, report exactly one allocation, and match
neither approved rule.
Any unexpected or malformed suppression row/table, duplicate template within
one process table, zero measurement, unrelated leak, or negative-control
success fails CI. Bevy, Rust nightly, LLVM, sanitizer, or runner-image upgrades
require an unsuppressed audit and removal review for both rules.

## Local setup

```bash
# One-time per clone (enables the versioned pre-commit and pre-push hooks):
git config core.hooksPath .githooks

# Full CI parity:
./scripts/ci.sh

# Full CI parity for a pull request (use the exact base commit):
DIFF_COVERAGE_BASE=<pull-request-base-sha> ./scripts/ci.sh
```

## cargo-deny ≠ source attributes

`cargo-deny` cannot ban `#[ignore]` or `coverage(off)`. Those are covered by Trunk + runtime flags above.
