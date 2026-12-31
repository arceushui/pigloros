# CI core-cache policy

The `test`, `clippy`, and `coverage` jobs restore their Rust caches on every
eligible run, but write them only from `main`:

```yaml
save-if: ${{ github.ref == 'refs/heads/main' }}
```

Every other Rust cache in `ci.yml`, the Docker layer cache (`cache-to` is
empty off `main`), and the benchmark cache follow the same rule. The repository
cache budget is shared: on 2026-10-16 per-PR writes held 10.7 GB against the
10 GB limit, so LRU eviction removed `main`'s `test` cache and every pull
request compiled the workspace cold.
`assert_pull_requests_never_write_caches` in the policy test keeps every
`ci.yml` and benchmark cache write on `main`.

The ASan archive build and the mutation, fuzz and ThreadSanitizer workflows
keep no Rust cache. Measured 2026-12-23, the ASan build took 15m35s to 21m11s
without its 1.4 GB cache and 15m42s to 21m07s with it, and the mutation cache,
saved only per pull request, left the baseline jobs read cold. The nightly fuzz
and ThreadSanitizer caches, about 2.2 GB a night, were gone before the next
night: the sampled scheduled runs, of ThreadSanitizer from 2026-12-25 and of
fuzz from 2026-12-23, both to 2026-12-30, found no cache, apart from one fuzz
job on 2026-12-27. The ASan, mutation and CI workflow policy tests reject a
cache step in those jobs. The `workflow_dispatch` deploy workflow writes its
Docker cache from whichever ref an operator dispatches, normally `main`.

## Debug info

`feature-matrix` and `clippy` build with `CARGO_PROFILE_DEV_DEBUG: "0"`, and
`modules-structure`, which restores the `clippy` entry, sets the same value
because it is part of the cache key. Measured 2026-12-31 on hosted runners, one
cold build from an empty target directory each, archived with `zstd` after the
removals `rust-cache` makes before it saves. The same archiving, applied to the
restored `feature-matrix`, `clippy`, `coverage` and `test-nextest` entries of
`main`, reproduced their stored sizes within 0.1%.

| Job | Debug info | Archive | Cold build | Build on its own cache |
| --- | --- | --- | --- | --- |
| `feature-matrix` | default | 1143 MB | 548 s | 230 s |
| `feature-matrix` | `line-tables-only` | 1105 MB | 555 s | 226 s |
| `feature-matrix` | `0` | 838 MB | 398 s | 179 s |
| `clippy` | default | 836 MB | 356 s | 168 s |
| `clippy` | `line-tables-only` | 828 MB | 340 s | 161 s |
| `clippy` | `0` | 655 MB | 369 s | 176 s |

These sizes, and in the second table below those of `feature-matrix`, `clippy`,
`reference-evaluator-release`, `materialize-conformance-bundles`, the memory
store benchmark and `static-launcher`, are upper bounds: their measurement also
kept outputs of workspace tests whose names a test target of some dependency
shares, which `rust-cache` removes.

The stored entries held 1883 MB and 1267 MB with default debug info, well above
a fresh build. A changed lockfile or manifest restores the previous entry by its
key prefix. `rust-cache` then removes the other files in each profile folder
whatever their age, but from `deps`, `build` and `.fingerprint` only what is
older than one week, and before it saves it keeps the rest by package name, not
by hash, so up to a week of old builds of each dependency still in the graph
went into the next entry.

## Clean builds on `main`

Every job that can save a Rust cache, except `coverage`, has one step right
after the restore. On `main`, when the restore was not an exact match
(`cache-hit` is not `true`), it deletes `target`, so the entry saved from
`main` comes from one build of an empty directory. Pull requests keep the
inexact restore, restore-only jobs are unchanged, and an exact match restores
an entry built this way and saves nothing. `~/.cargo/registry` needs no such
step: before it saves, `rust-cache` removes the crate files and sources the
lockfile no longer names, and `registry/src` and `registry/cache` had the same
sizes in the stored entries and in fresh builds.
`test_saved_cache_entries_are_built_from_a_clean_target_except_coverage`
rejects a saving job without the step, and the step on `coverage`.

`coverage` keeps the inexact restore on `main` as well, because a cold run there
takes most of its limit: the two seen on `main` come to 37 and about 41 of 45
minutes, as described below. On 2026-12-31 its stored entry had the size of a
clean one; a run that found no cache had saved it. Its entry can carry old
dependency builds, bounded to about a week of builds by the removal described
above.

The price is that the jobs with the step build cold on `main` after every
change of a cache key, and a lockfile change is one. Measured 2026-12-31 on
hosted runners: the build steps of each job run without a cache, and the
archive made as above. The job estimate adds the other steps of a real run and
the cache save to those build steps; for the memory store benchmark the build
step figure is its compile time.

| Job | Stored entry | Entry built clean | Cold build steps | Cold job, estimated | Limit |
| --- | --- | --- | --- | --- | --- |
| `coverage` | 1214 MB | 1214 MB | 1504 to 1576 s | 28 to 30 min, see below | 45 min |
| `test-shard` | 2227 MB | 1209 MB | 1107 to 1133 s | 20 to 22 min | 30 min |
| `reference-evaluator-release` | 517 MB | 517 MB | 567 s | 11 min | 30 min |
| `feature-matrix` | 1883 MB | 838 MB | 398 s | 8 min | 30 min |
| `clippy` | 1267 MB | 655 MB | 369 s | 8 min | 30 min |
| `materialize-conformance-bundles` | 543 MB | 543 MB | 330 s | 7 min | 20 min |
| memory store benchmark | 368 MB | 368 MB | 305 s | 6 min | 30 min |
| `static-launcher` | 732 MB | 419 MB | 267 s | 6 min | 45 min |
| `conformance-non-linux` | 482 MB | not measured | 187 s | 4 min | 20 min |

With the Trunk and Docker caches (1224 MB together) these entries total 7.5 GB
when each is clean, against 10.5 GB stored before. Builds that `coverage`
carries over come on top. An entry that `main` saved before this step existed
stays until its key changes.

`coverage` builds cold on `main` only when no entry can be restored at all, as
after a toolchain or environment change or an eviction. A lockfile change still
restores the previous entry.

Real cold runs have been slower than its row. The runner of the measurement
compiled in 10 minutes and tested in 10 to 12, against 13 to 15 and about 16 on
the two cold `main` runs of 2026-12-31. With the converter's few seconds in
place of the old LCOV export, those runs come to 37 minutes (it succeeded) and
about 41 minutes (the limit cancelled it during the old export). Joining the
slowest cold compile seen (888 s) with the slowest remainder of a run gives 44
minutes, which no run has shown. A `main` run that exceeds the limit saves no
entry and publishes no `cargo-crap` baseline, so the next one is cold again.

The other jobs have no real cold run to compare with, so their rows may be low
in the same way. For `test-shard`, joining the slowest shard job seen with the
cold compile gives about 24 minutes of 30.

## Mechanism

This is the runtime mechanism, not a convention enforced by a wrapper. The
pinned `Swatinem/rust-cache` action documents `save-if: false` as
restore-only, and its save implementation writes only when the resolved input
is `true`. GitHub Actions permits `github`-context expressions in a step's
`with` values; a pull-request run's `github.ref` is its merge reference rather
than `refs/heads/main`.

The compact executable contract in
[`scripts/test_ci_workflow_policy.py`](../../scripts/test_ci_workflow_policy.py)
protects the `pull_request` and `main` push triggers, the core jobs'
main-push reachability, the unconditional scope and preflight prerequisites,
the three cache identities, the pinned action revision, and the main-only
write condition. The contract requires the unfiltered `pull_request` trigger
and the exact `push: {branches: [main]}` mapping, so neither ordered
branch-exclusion nor path filters can superficially retain `main` while
suppressing a trusted writer. The `pinned-dependencies`, `source-policies` and
`owner-bridge-policies` policy jobs must themselves remain main-reachable and
required preflight inputs. It also requires each
cache step to run on pull requests, so a step-level condition cannot turn a
restore into a silent skip. Adversarial mutations prove those trigger,
prerequisite, reachability, and restore-path protections fail closed. It
reuses the existing pinned-PyYAML policy-test harness. It deliberately replaces
a standalone checker and its self-test: direct assertions are enough for this
small, repository-specific workflow invariant.

Shell `grep` is not used because it cannot reliably associate YAML fields with
the intended job. Adding `yq` would introduce a second parser/tool dependency
solely for this assertion. The other Python policy scripts remain appropriate
where they validate larger structured contracts (for example, ASan and
`cargo-crap`) or generate/verify structured evidence; they should not be
rewritten merely to eliminate Python.

## Sources

- [Pinned rust-cache action metadata](https://github.com/Swatinem/rust-cache/blob/d1527c8f67ef9af357290475d4af4b0fab8f12e0/action.yml)
- [Pinned rust-cache save implementation](https://raw.githubusercontent.com/Swatinem/rust-cache/d1527c8f67ef9af357290475d4af4b0fab8f12e0/src/save.ts)
- [GitHub Actions contexts](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
- [GitHub cache access restrictions](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#restrictions-for-accessing-a-cache)
