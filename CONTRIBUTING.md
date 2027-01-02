# Contributing to PiglorOS

Thank you for contributing. PiglorOS is a Rust workspace with a deliberately
strict, hosted CI process. Keep changes focused, preserve the project
vocabulary in [`CONTEXT.md`](CONTEXT.md), and use the repository's existing
tools and policy checks before adding new automation.

The shortest path from a fresh checkout to a reviewable pull request is:

```mermaid
flowchart LR
    A["Read README and CONTEXT"] --> B["Create a task worktree"]
    B --> C["Enable versioned hooks"]
    C --> D["Make a focused change"]
    D --> E["Run the applicable existing checks"]
    E --> F["Commit and push"]
    F --> G["Open or update the draft pull request"]
    G --> H["Mark ready and resolve required CI gates"]
```

## Start with the repository guidance

Read these files before making a change:

- [`README.md`](README.md) — project overview, workspace layout, and common commands.
- [`CONTEXT.md`](CONTEXT.md) — domain vocabulary and current product boundaries.
- [`AGENTS.md`](AGENTS.md) — worktree, tracker, coverage, and quality-gate rules.
- [`docs/test-policy.md`](docs/test-policy.md) — test, coverage, and change-risk policy.
- [`docs/merge-queue.md`](docs/merge-queue.md) — how pull requests are approved and merged through the merge queue.

Keep current contributor instructions and public behavior documentation in Git.
Dated plans, execution notes and private decision history are project records;
they are not evidence of current implementation behavior and are not required to
understand the public contract.

## Set up an isolated worktree

The project uses one worktree per task. Do not make task changes directly on
`main`.

```bash
git fetch origin main
git worktree add ../pigloros-<task-name> -b <branch-name> origin/main
cd ../pigloros-<task-name>

# Enable the versioned pre-commit and pre-push hooks once per clone.
# pre-commit: cargo fmt --check, full staged Trunk check, lockfile check and
# targeted Clippy; pre-push: full Trunk check over the pushed commits.
git config core.hooksPath .githooks

rustup show active-toolchain
```

The toolchain is pinned in `rust-toolchain.toml` and currently requires Rust
1.97.1 with rustfmt, clippy, and llvm-tools-preview. Keep secrets outside
version control; for example, verify private files with:

```bash
git check-ignore -- .secrets/ledger.key
```

The local hooks are an early feedback mechanism. They do not replace the
hosted required checks.

## Make a focused change

Before editing, classify the change and identify its public seam. New crates,
plugins, binaries, durable public APIs, storage or security boundaries,
protocols and coordinate models require an accepted architecture decision
before implementation, unless the project owner explicitly authorizes work to
proceed while it is Proposed.
Tests should exercise public interfaces rather than implementation details.

Use the existing repository commands and policy tools. A one-off script that
duplicates a tool's coverage, lint, or policy behavior is not a substitute for
the configured gate.

The normal local entry point is:

```bash
./scripts/ci.sh
```

For a pull request, the coverage diff can be evaluated against the exact base
commit:

```bash
DIFF_COVERAGE_BASE=<pull-request-base-sha> ./scripts/ci.sh
```

The individual commands are also useful while iterating:

```bash
cargo fmt --all -- --check
cargo test --workspace --all-features --locked -- --include-ignored
cargo clippy --workspace --all-features --all-targets --locked -- \
  -D warnings -W clippy::pedantic
RUSTC_BOOTSTRAP=1 cargo llvm-cov --workspace --all-features --locked \
  --summary-only --fail-under-lines 99 --fail-under-regions 99 \
  -- --include-ignored
```

See [`docs/test-policy.md`](docs/test-policy.md) for the rules behind these
commands. In particular, ignored tests must run, `coverage(off)` is test-only,
rustdoc `ignore` fences are not allowed, and production code must not be
exempted merely to satisfy coverage.

## How CI chooses its scope

The main CI workflow runs for pull requests, pushes to `main`, a daily
schedule, and manual dispatches. Pull requests first run `ci_change_scope`. The trusted base
revision provides `.github/rust-scope.yml`, which keeps the decision about
whether a change affects Rust code out of the pull request's untrusted edits.

```mermaid
flowchart TD
    T["Pull request, main push, or manual run"] --> S["ci_change_scope"]
    S --> Q{"Rust-affecting path?"}
    Q -->|"yes"| R["Run the complete Rust blocking path"]
    Q -->|"no"| D["Skip Rust jobs successfully"]
    D --> L["Keep scope, Trunk, and CodeQL policy checks visible"]
    R --> G["ci-gate validates every blocking result"]
    L --> G
```

The documentation-only allowlist currently covers Markdown, MDX, AsciiDoc,
reStructuredText, `.agents/**`, and `docs/**`. Rust source, Cargo manifests,
the lockfile, toolchain files, scripts, workflows, fixtures, and unknown paths
are treated conservatively as Rust-affecting. A policy or workflow change
should therefore be expected to run the full gate set.

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> FullSuite: "Rust, Cargo, script, workflow, fixture, or unknown path"
    Unknown --> DocsOnly: "Every path is in the documentation allowlist"
    DocsOnly --> ScopeGate: "Scope job succeeds"
    FullSuite --> RustGates: "Scope job marks rust=true"
    ScopeGate --> [*]
    RustGates --> [*]: "ci-gate and required checks pass"
```

### Draft pull requests run the quick checks

Each push to a draft pull request runs scope, Trunk, the policy and conformance
jobs, `fmt`, `feature-matrix`, `test`, the test shards, `clippy`,
`static-launcher`, `credential-custody` and `ledger-windows`, within the usual
change and package scope. Coverage, CodeQL, `asan-build`,
mutation and the two owner lanes skip, and so does every job that waits for one
of them: the normal checks, cargo-crap and the ASan shards. The QEMU evidence lanes and the fuzz targets skip
too; their contract and policy jobs still run.

The gate and the two reporters run as `draft-gate`, `draft-mutation` and
`draft-codeql`, so the required `ci-gate`, `diff mutation testing` and
`CodeQL (Rust)` stay pending. `draft-gate` is red unless every quick job
succeeds and every other job is skipped. A skipped caller job shows its
unevaluated name expression in the checks list.

The order for a pull request:

1. Push while it is a draft until the quick checks and the independent review
   are clean.
2. Mark it ready. The full run starts on the same commit.
3. Wait for the full run to be green, then add `ready for review`.
4. To fix anything, convert it back to draft, push, then mark it ready again.

Trunk's merge-queue test pull requests (`trunk-merge/*`) are drafts and always
run in full, as do pushes to `main`, scheduled and manual runs.

### Affected-package scope (phase 1)

A Rust-affecting pull request does not always run every package through the
plain test and lint jobs. The same trusted-base scope job runs
`scripts/affected_packages.py`, which maps every changed path (both sides of a
rename) to the workspace member whose directory contains it and selects:

- every changed member;
- every member that depends on a selected member through any dependency kind
  (normal, dev, build, target-specific, `workspace = true`);
- every member whose Rust sources name a changed path or a selected member's
  files (`include_bytes!`, `include_str!`, `CARGO_MANIFEST_DIR` joins, and
  workspace-relative paths); a library-side reader also selects its dependents.

`test-shard`, the doctests in `test`, `feature-matrix`, `clippy`, `rustdoc`,
`asan-build` and `asan` then run with `-p` for exactly that set. Coverage,
cargo-crap, mutation, CodeQL, Docker, conformance, `ledger-windows` and
`owner-bridge-windows` keep their own scope.

Any doubt runs the whole workspace (`--workspace`): a push to `main`, a manual
run, a Trunk merge-queue test pull request (`trunk-merge/*`), failed change
detection, a changed-file list that may be truncated (3000 files) or cannot be
listed, a path outside every member that is not documentation (the root
manifest, `Cargo.lock`, toolchain and Cargo configuration, scripts, fixtures,
workflows, a new crate), or a resolver failure. Because every Cargo command
runs with `--locked`, a change to the internal dependency graph also changes
`Cargo.lock` and so runs everything. The merge queue therefore always tests
the whole workspace before anything reaches `main`.

### QEMU guest lanes

Three lanes boot a guest under QEMU: `plugin-conformance-qemu`,
`non-interference-qemu` and `qemu-closure-evidence`. `ci.yml` calls a lane on a
pull request that changes a path in the lane's list in
`.github/rust-scope.yml` (`plugin_conformance_qemu`, `non_interference_qemu` or
`qemu_closure`), read from the trusted base revision. Each list includes the
lane's workflow, `ci.yml` and `rust-scope.yml`. A matching path runs the lane
even if the change does not affect Rust. All three run when change detection
fails, the base revision has no list, or the pull request changes 3000 files or
more. A rename matches by its old and its new path.

`ci-gate` requires success from a lane in scope and accepts a skip only from a
lane out of scope. A failed guest run therefore stops the merge. A pull request
in scope waits for the guest run, which can take hours. On a draft, a lane runs
its policy jobs and, for the closure lane, the kernel cache self-test. It does
not build evidence. Each lane ends with an `evidence verdict` job, which fails a
full run whose evidence did not succeed. Check names start with the lane's name,
for example `qemu-closure-evidence / evidence (x86_64)`.

The plugin conformance and non-interference lanes also run daily and on
request. The closure lane runs only from `ci.yml`. The separate
`qemu-kernel-cache` workflow publishes the signed kernel on a push to `main`
that changes the kernel's inputs, after the closure lane's policy checks. It is
the only QEMU workflow with `contents: write`, which no pull request run gets.

### Pushes to `main` that the merge queue already tested

On a push to `main`, `scripts/main_run_scope.py` asks the GitHub API for a
merge-queue test run that the Trunk app started in this repository, that had
completed with success by the time of the decision, and that either has the git
tree of the pushed commit or has the tree of a later first-parent `main` commit
whose queue branch grew from a `main` commit older than the pushed one. Only the
first commit after that base to reach the tested tree counts, and none when the
base already has it, so a revert back to the tree vouches for nothing before
it. Such an earlier commit is covered by the tested tree, not
by a test of its own tree. The decision runs right after the push and waits at
most a minute for a young commit, so a queue run still running then does not
count.

The push leaves a job out only if that same job, including every called and
matrix job, concluded `success` in that run's latest attempt. A job the queue
run skipped, failed, renamed or does not list makes the push run in full. The
Windows readiness soak is judged on its own: the push leaves it out only if the
queue run passed it. A tested push therefore keeps coverage and the two owner
lanes (inputs of the cargo-crap baseline), cargo-crap itself, CodeQL, the module
and dependency-graph reports, which the queue never runs, and the bundle
materialization, whose published variant the queue never runs. `ci-gate` judges
exactly that set.

The artifacts the left-out jobs upload are not made for such a commit, among
them `reference-evaluator-<sha>`, which no workflow, script or deployment reads;
`deploy.yml` builds its own notice bundle. The daily run makes them for the
commit it runs on.

The run is a full one when the commit changes a Cargo manifest or lockfile, the
toolchain, Cargo configuration, a Dockerfile or anything under `.github/` (a
cache key or the checks themselves may change), and whenever the API answer is
missing, failed or unexpected. The daily run is always full, so a main-only
cache that GitHub evicted is written again within a day. It publishes a
cargo-crap baseline only for a commit that has none.

## Required CI sequence

CI is deliberately staged. A draft pull request gets the quick checks without
the expensive lanes. On a ready one, preflight gates all Cargo-heavy work and
the core set gates the normal checks; CodeQL, mutation and the ASan build start
beside the core jobs to shorten the run. The QEMU guest lanes are the exception:
they start right after the scope job, before the preflight checks. The normal
checks, the mutation shards and the ASan shards each have their own limit on
concurrent runners.

```mermaid
flowchart TD
    S["ci_change_scope"] --> P["Fast preflight"]
    P --> C["Core: at most eight runners"]
    C --> R["cargo-crap"]
    C --> N["Normal checks: at most six runners"]
    P --> Q["CodeQL"]
    P --> B["ASan archive build"]
    P --> M["Mutation: up to twenty-four shards on at most eight shard runners, plus the baseline"]
    B --> A["ASan: eight shards on at most five runners"]
    R --> G["ci-gate"]
    N --> G
    Q --> G
    M --> G
    A --> G
    P -. "failure" .-> X["Stop downstream work"]
    C -. "failure" .-> X
```

### Stage 1: fast preflight

Pull requests run Trunk in its native diff mode before Cargo-heavy work. The
same stage validates pinned workflow dependencies, the repository's source and
owner-bridge policy checks, and the Linux/non-Linux conformance boundaries.
The policy checks run as three parallel jobs so each one stays well inside its
10-minute limit: `pinned-dependencies` (supply-chain pins plus workflow, CI,
vector and notice policy tests), `source-policies` (the source-confinement
checkers) and `owner-bridge-policies` (the owner-bridge unsafe, lock,
subject-encryption and Windows shim coverage checks). Rust-affecting changes
and every non-pull-request event run all three, and the next stage and
`ci-gate` require each to pass.

```mermaid
flowchart LR
    S["Trusted scope"] --> T["Trunk changed-file check"]
    S --> P["pinned-dependencies"]
    S --> SP["source-policies"]
    S --> OP["owner-bridge-policies"]
    S --> F["Conformance fixtures"]
    S --> N["Non-Linux boundary"]
    T --> G["preflight pass rule"]
    P --> G
    SP --> G
    OP --> G
    F --> G
    N --> G
```

The standalone `trunk-check.yml` workflow performs the full-repository Trunk
audit on `main` and on schedule. It does not duplicate the pull-request diff
check.

### Stage 2: core quality gates

Each stage waits for the previous stage's jobs directly. Its job condition
repeats that stage's pass rule (the canonical expressions live in
`scripts/ci_stage_policy.py`), so no stage waits in the runner queue for an
aggregator job first.

After preflight, the core jobs start together:

```mermaid
flowchart TD
    P["preflight pass rule"] --> F["fmt"]
    P --> T["test: doctests"]
    P --> M["feature-matrix"]
    P --> S["test-shard x3: nextest partitions"]
    P --> C["clippy"]
    P --> V["one coverage execution"]
    S --> A["test-shards: every test ran once"]
    F --> G["core pass rule"]
    T --> G
    M --> G
    A --> G
    C --> G
    V --> G
```

The core checks and their immediate cargo-crap consumer mean:

1. `fmt` runs `cargo fmt --all -- --check`.
2. `test` runs workspace doctests with all features, the locked dependency graph,
   and `--include-ignored`. The `test-shard` matrix runs every other test with
   cargo-nextest `--run-ignored all`, split
   across three runners by `--partition slice:k/3`. `test-shards` then proves
   from the shard summaries that every test ran exactly once and none was
   skipped. The test gate is workspace-wide; Cargo has no built-in
   changed-test selector. The crypto dependencies that dominate test CPU time
   build at `opt-level = 3` in the dev and test profiles (see `Cargo.toml`);
   workspace crates stay unoptimized, except for three in the ASan build.
3. `feature-matrix` checks all workspace targets both without default features
   and with all features, runs the no-default-feature Plugin trust registry
   Memory vectors, and proves reference evaluator independence and the
   conformance adapter dependency graph.
4. `clippy` runs all targets with all features and warnings denied and the
   repository's pedantic policy. It is the all-features type check. It also
   lints the separate fuzz workspace.
5. `coverage` performs one complete `cargo llvm-cov nextest` run. `covgate`
   checks changed production Rust code first from that report, then the same
   report is checked against the full workspace 99% line and 99% region
   floor. `scripts/coverage_json_to_lcov.py` derives the LCOV line records from
   that same report, instead of exporting the profile data a second time, and
   uploads them for the next gate.
6. `cargo-crap` consumes that LCOV and a trusted baseline. Existing function
   scores may not regress, and new functions must score at most 30.

There is no custom changed-test mapper. Cargo and nextest do not provide a
reliable affected-test mapping for this workspace, so the core nextest shards
partition the complete suite. Coverage still checks changed production code
first without a second instrumented execution:

```mermaid
flowchart LR
    R["One llvm-cov report"] --> D["Changed production Rust: 99/99"]
    D --> W["Workspace: 99/99"]
    W --> L["Export LCOV"]
    L --> C["cargo-crap"]
```

### Stage 3: normal checks

The complete core set passing releases the normal checks and, beside them, the
lightweight `cargo-crap` analysis. `cargo-crap` also waits for the native
Windows owner lane's LCOV; nothing else in this stage does, so a slow or failed
Windows lane never delays or hides the normal checks. `ci-gate` requires
`cargo-crap` directly. Audit, deny, and shear share one runner; browser parity
replaces the completed WASM packaging job rather than adding another concurrent
runner.

```mermaid
flowchart TD
    CG["core pass rule"] --> D["rustdoc"]
    CG --> E["reference evaluator"]
    CG --> B["conformance bundles"]
    CG --> P["audit → deny → shear"]
    CG --> X["Docker"]
    CG --> W["WASM package"]
    CG --> CR["cargo-crap"]
    OW["owner-bridge-windows (native LCOV)"] --> CR
    CR --> CI["ci-gate"]
    W --> BP["browser parity"]
    D --> CI
    E --> CI
    B --> CI
    P --> CI
    X --> CI
    BP --> CI
```

`modules-structure` and `depgraph` are reporting-only jobs. They run after a
successful normal stage and `cargo-crap` on `main`, not on pull requests.

### CodeQL, mutation and ASan

CodeQL starts beside the core jobs once preflight passes and uses none of their
output. Documentation-only pull requests run it even if preflight fails. Only a
draft skips it: the `main` ruleset's code-scanning rule needs an analysis for
every head that can merge.

Mutation and `asan-build` start beside the core jobs once preflight passes; the
ASan shards start once `asan-build` passes. Neither lane uses the output of a
core or normal check, so a failure there does not stop them, but `ci-gate`
requires every core and normal check, CodeQL, mutation and ASan. A draft pull
request skips both lanes.
Mutation is changed-line scoped. A `mutation-plan` job lists the diff's mutants
without building, cuts each package's mutants into equal slices and spreads
them over at most twenty-four shards, counting each run's build and baseline as six
mutants; a shard may run slices of several packages. At most eight shards run at
once; a diff with no mutants takes no shard runner. Each cargo-mutants run takes
a slice of one package, so its unmutated baseline tests only that package, as
each of its mutants does. Each shard lists the mutants again and rejects a
mutant set, total or shard count that differs from the plan. Each runner uses
one mutation worker with one compiler job
and four libtest harness threads. These four configured harness
slots are not a hard CPU or process limit. The shards retain the full
selection and the existing 60-minute watchdog, 240-second Test limit and
600-second Build limit; they do not omit slow tests or extend their deadlines.
A separate `mutation-baseline` runs the full unmutated workspace with all features,
the locked dependency graph, and the same pinned nightly and libtest arguments
as the shards, split by package into two parts so each has room under its limit.
Stable core tests cannot prove the nightly-only harness. It runs beside the
shards, and the fan-in rejects their results unless every part passes. Every
shard uses `--baseline run` to prove its
own unmutated scratch copy before testing mutations. This prevents missing
scratch-copy fixtures from counting as caught mutants. The aggregate requires
the plan, the shared baseline, the passing weakened-test canary, and every
planned shard; skipped shards pass only when the plan has none. The canary runs
on every mutation-relevant change, whatever the plan says; it
requires the named deliberately missed mutant in the uploaded report. This is
an ongoing regression guard and used 22 runner seconds in a measured hosted
run.

```mermaid
flowchart TD
    G["preflight pass rule"] --> R{"Mutation-relevant PR, not a draft?"}
    R -->|"no"| S["Successful skip"]
    R -->|"yes"| B["Full same-nightly mutation baseline, two parts"]
    R -->|"yes"| C["Deliberately weakened-test canary"]
    R -->|"yes"| P["Shard plan from the diff"]
    P --> M["Planned changed-line shards, at most eight runners"]
    C --> M
    P --> MG["diff mutation testing"]
    B --> MG["diff mutation testing"]
    C --> MG["diff mutation testing"]
    M --> MG["diff mutation testing"]
    MG --> CI["ci-gate"]
    S --> CI
```

ASan tests run beside mutation. Their instrumented build runs on one runner
beside the core jobs: `asan-build` compiles the selected test targets once
with `cargo nextest archive` and uploads four archives: three that split the
tests outside `pos-conformance` by package, one for each remainder shard, and
a filtered `pos-conformance` archive. The ASan shards and `ci-gate` both
require it. It builds the standard library and the three key file crates with
light optimization, and compiles crates four at a time while
`scripts/asan/serial-link.sh` admits one link at a time. Each remainder shard
downloads its own archive; five conformance shards download the filtered
archive. Each runs tests without compiling. The archive is extracted into the
workspace, so `target/` sits at the path compiled into
`CARGO_BIN_EXE_*`.

The previously dominant `bundle_contract_public` target is split through
nextest's native `slice:1/2` partitioning. The non-conformance workspace
remainder is split by three package filtersets that do not overlap, while
`conformance-remainder` runs the conformance library, binaries, and
profile/provider targets. Shards select their tests with nextest filtersets.
The selected packages, features, test targets, ignored-test handling, and
sanitizer scope are unchanged.

Execution isolation is stricter. `bundle-coverage`, `moat-proof`, and the
conformance library, binary, profile, and provider tests previously ran under
libtest, many tests per process. They now run one process per test under
nextest, so LeakSanitizer checks each test on its own exit.

```mermaid
flowchart LR
    M["core set passed"] --> J{"Both succeeded"}
    B["asan-build archive"] --> J
    J --> P1["bundle-public 1/2"]
    J --> P2["bundle-public 2/2"]
    J --> C["bundle coverage"]
    J --> O["moat proof"]
    J --> R1["remainder-1"]
    J --> R2["remainder-2"]
    J --> R3["remainder-3"]
    J --> CR["conformance-remainder"]
    P1 --> G["ci-gate"]
    P2 --> G
    C --> G
    O --> G
    R1 --> G
    R2 --> G
    R3 --> G
    CR --> G
```

All features, ignored tests, sanitizer instrumentation, leak detection, and the
negative leak control remain required. Partitioning changes wall-clock time,
not scope.

The `ci-gate` job is the single blocking fan-in for the main CI workflow. It
needs every blocking job directly and requires each to succeed, except the jobs
its script names as skipped for the event and change scope. A job added to its
`needs` is therefore required to succeed, and the CI policy test rejects a
blocking job that is missing from the list. Individual jobs are implementation
details; branch protection should require the aggregate check. It runs even
when the run is cancelled, because GitHub treats a skipped required check as
passed.

```mermaid
flowchart TD
    B1["preflight jobs"] --> G["ci-gate"]
    B2["core jobs"] --> G
    B3["normal checks"] --> G
    B6["cargo-crap"] --> G
    B7["owner-bridge-windows (when in scope)"] --> G
    B4["diff mutation testing"] --> G
    B5["ASan build and shards"] --> G
    G --> M{"All required results are success?"}
    M -->|"yes"| P["CI may be merged when other repository rules pass"]
    M -->|"no"| F["Pull request remains blocked"]
```

## Other workflows

The repository also has separate workflows for concerns that should not make
every pull request wait for a full stable-CI run:

```mermaid
flowchart LR
    PR["Pull request"] --> CI["Staged CI: Trunk, CodeQL, mutation, ASan"]
    PR --> FU["Targeted fuzzing when fuzz scope applies"]
    MAIN["main"] --> TC["Full Trunk audit"]
    MAIN --> RP["Module and dependency reports"]
    PERIODIC["main or schedule"] --> TS["ThreadSanitizer"]
    PERIODIC --> FU
    MANUAL["Manual dispatch"] --> DP["Deploy after explicit environment choice"]
```

Fuzzing, ThreadSanitizer, and deploy retain their own triggers and policies;
inspect their workflow files when a change touches those boundaries.

## How CI installs Cargo tools

`taiki-e/install-action` installs the tools listed in its own manifests, which
carry their digests. Every use sets `fallback: none`, so a tool outside those
manifests fails instead of being fetched by `cargo-binstall`.

`cargo-modules`, `cargo-depgraph` and `cargo-fuzz` are not in them.
[`scripts/install-pinned-tool.sh`](scripts/install-pinned-tool.sh) installs
these three from a release URL and SHA-256 written in the script. To update one:

1. Find the new release. `cargo-fuzz` publishes its own binaries. The other two
   come from
   [QuickInstall](https://github.com/cargo-bins/cargo-quickinstall/releases);
   prefer an upstream binary if one is published.
2. Read the SHA-256 of the x86_64 Linux archive, and compare it with a download
   of the archive:
   `gh release view TAG --repo OWNER/REPO --json assets --jq '.assets[] | .name + " " + .digest'`.
3. Change `url` and `sha256` in the script, then run
   `python3 scripts/test_install_pinned_tool.py`.
4. Try the new pin with
   `CARGO_HOME="$(mktemp -d)" bash scripts/install-pinned-tool.sh NAME`. It
   downloads and checks the archive but does not run the program. Pull requests
   do not run the `cargo-modules` and `cargo-depgraph` jobs, so a wrong pin of
   these two would otherwise fail only on `main`.

To add another tool to `install-action`, check that the pinned action has a
manifest for it, then add its name to `ACTION_TOOLS` in that test.

## Pull request checklist

```mermaid
sequenceDiagram
    participant C as Contributor
    participant R as Repository
    participant A as GitHub Actions
    participant V as Reviewer

    C->>R: Push focused branch as a draft
    R->>A: Start the quick checks
    C->>R: Mark ready once they and the review are clean
    R->>A: Start scoped workflows
    A-->>C: Report gate results and artifacts
    C->>R: Push fixes if a gate fails
    R->>A: Cancel superseded run and start the new head
    A-->>V: Publish required aggregate checks
    V->>R: Review diff and evidence
    R-->>C: Merge only after required checks pass
```

Before requesting review, confirm:

- the change is on a task worktree and the branch is based on current `main`;
- before each push, the branch includes the latest `origin/main` and, for a
  stacked pull request, its updated parent branch;
- the diff is focused and does not include secrets, generated noise, or
  unrelated formatting;
- public terminology matches [`CONTEXT.md`](CONTEXT.md);
- tests use public seams and ignored tests are not used to hide failures;
- documentation-only changes stay within the documentation scope when that is
  intentional;
- Rust-affecting changes include the relevant test, coverage, and policy
  evidence; and
- the pull request description explains any hosted-only or resource-dependent
  validation and links to the relevant artifacts.

Pull requests merge only through the merge queue: a maintainer adds the
`ready-to-merge` label after review. Who can merge, queue behaviour, and
troubleshooting are in
[`docs/merge-queue.md`](docs/merge-queue.md).

When a hosted gate fails, fix the earliest meaningful failure first. Read the
job log and uploaded artifact before changing timeouts, shard counts, or
thresholds. A retry is useful for a known transient runner failure; it is not
evidence that a product or policy failure is resolved.

```mermaid
flowchart TD
    F["Required check fails"] --> E["Read the exact job log and artifact"]
    E --> K{"Failure class?"}
    K -->|"format or lint"| L["Run the pinned formatter or lint command"]
    K -->|"test"| T["Reproduce the affected workspace test with ignored tests included"]
    K -->|"coverage"| C["Inspect changed-code misses, then workspace summary"]
    K -->|"cargo-crap"| Q["Compare the trusted baseline and current LCOV"]
    K -->|"mutation or ASan"| X["Inspect shard output and sanitizer diagnostics"]
    K -->|"runner or transport"| R["Confirm external failure before retrying"]
    L --> P["Push the smallest corrective change"]
    T --> P
    C --> P
    Q --> P
    X --> P
    R --> P
    P --> A["Wait for the new head's checks"]
```

For the complete policy, including coverage attribution, trusted cargo-crap
baselines, hardware-dependent startup, and ASan scope, see
[`docs/test-policy.md`](docs/test-policy.md).
