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
`ci.yml`, fuzz, ThreadSanitizer and benchmark cache write on `main`.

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

The stored entries held 1883 MB and 1267 MB with default debug info, well above
a fresh build. A changed lockfile or manifest restores the previous entry by its
key prefix, and `rust-cache` keeps the older builds of every dependency that is
still in the graph, so entries grow until the environment or toolchain part of
their key changes.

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
