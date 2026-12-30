# Supply-chain pinning

External GitHub Actions, Docker Actions, and Docker base images are pinned to
immutable revisions. The repository syntactically enforces these reference
forms with:

```bash
bash scripts/check-pinned-dependencies.sh
bash scripts/test-check-pinned-dependencies.sh
```

The `pinned-dependencies` CI job runs the first command on every
Rust-affecting pull request and every push. Its source-confinement and
owner-bridge policy checks run beside it in the parallel `source-policies` and
`owner-bridge-policies` preflight jobs, and the core stage and `ci-gate` require all three. The second command is run locally and in CI to verify that the guard
rejects floating, multiline, and malformed Action and image references. The
offline checker validates reference syntax; it cannot prove that a 40-hex
Action revision exists or is a commit in the upstream repository.

Workflow and Action metadata is safely parsed with PyYAML, then every mapping
and sequence is traversed for semantic `uses` keys. This includes compact/flow
maps, explicit or folded keys, tagged scalars, escaped key text, and anchor
aliases. Duplicate mapping keys, unsafe tags, non-mapping documents, collection
alias cycles, and non-string `uses` values fail closed. A local `./path`
reference must stay inside the repository and resolve to one of:

- a reusable workflow under `.github/workflows`;
- a directory containing exactly one `action.yml` or `action.yaml`.

Local Action metadata is checked recursively wherever it lives in the
repository. Missing metadata, ambiguous metadata, references outside the
repository, and local-reference cycles fail the policy check.

CI installs PyYAML 6.0.2 from
`requirements-pinned-dependencies.txt` using `--require-hashes` and binary-only
wheels under a commit-pinned Python setup Action and Python 3.12.11. The
requirement records the SHA-256 hashes for the CPython 3.10 and 3.12 Linux
x86-64 wheels. The same file pins `jsonschema` 4.26.0 and its dependency closure
(`attrs`, `jsonschema-specifications`, `referencing`, `rpds-py` and
`typing-extensions`) for the JSON Schema 2020-12 validation of the Gateway v1
contract (`scripts/check_gateway_contract.py`, #301); `rpds-py` records the
CPython 3.12 Linux x86-64 and aarch64 wheel hashes. The checker also supports the repository host's distro-provided
PyYAML 5.4.1; other versions fail closed until their behavior and artifact
provenance are reviewed.

## Updating a pin intentionally

Use a reviewed dependency update rather than editing a tag in place.

1. Resolve the desired Action release. Prefer the dereferenced entry for an
   annotated tag, then validate that exactly one 40-hex revision was found:

   ```bash
   action_repository=https://github.com/OWNER/REPOSITORY.git
   action_version=VERSION
   action_refs=$(git ls-remote "$action_repository" \
     "refs/tags/$action_version" "refs/tags/$action_version^{}")
   action_sha=$(printf '%s\n' "$action_refs" | awk '$2 ~ /\^\{\}$/ { print $1 }')
   if [[ -z "$action_sha" ]]; then
     action_sha=$(printf '%s\n' "$action_refs" | awk '$2 !~ /\^\{\}$/ { print $1 }')
   fi
   [[ "$action_sha" =~ ^[0-9a-f]{40}$ ]] || {
     echo 'expected exactly one 40-hex Action revision' >&2
     exit 1
   }
   ```

   Replace the revision in the workflow or composite Action and retain/update
   its trailing release comment. Review the upstream tag and commit before
   accepting the update; the local syntax checker cannot do that remotely.

2. Resolve the desired Docker image to its multi-platform index digest:

   ```bash
   docker buildx imagetools inspect IMAGE:TAG
   ```

   Replace the `sha256:` digest while retaining the human-readable tag before
   `@` where the reference has one, as the Dockerfile's bases do.

CI, deploy and local builds pull only this project's public copies under
`ghcr.io/arceushui/pigloros/base/`, always by digest, so they share no pull
limit with anonymous users of Docker Hub or another public registry.
`scripts/check_image_sources.py` checks the tracked workflows, actions,
Dockerfiles, compose files, Makefiles and shell scripts. Every image reference
there must be a copy listed in `.github/pinned-images.txt`, by digest. A
`docker` command must be one of the lines the checker lists, and a `docker/*`
action one it lists with its inputs, so a new use is reviewed there. In Nix files
it refuses `dockerTools.pullImage` and `oci-containers` and checks only mentions
of the copies otherwise. It does not see Docker started by Python or another
program, an image passed at run time through a variable of a listed line, other
image tools such as skopeo or kind, actions outside `docker/*` that pull images
themselves, generated files, or shell written to hide the word `docker`.

To move a pin, follow "Images copied to this project's GHCR". Its second pull
request changes every reference:

- the two base images in the `Dockerfile`;
- the `ubuntu` image of the two isolated test runners, whose digest
  `scripts/check_isolated_test_runner_policy.py` also holds in
  `ISOLATION_IMAGE_DEFINITION`, together with each runner's own SHA-256 in
  `RUNNER_DIGESTS`;
- the BuildKit builder image in `driver-opts` of the Buildx setup step of
  `ci.yml` and `deploy.yml`.

GitHub publishes no rate limit for GHCR, so none is promised here.

3. Run both policy commands above, then build and smoke-test the image. The
   image build needs the third-party notice bundle in `third-party-notices/`
   (see below); download the `third-party-notices` artifact of a ci run into
   that directory:

   ```bash
   docker build --tag pigloros-gateway:pin-check .
   docker run --rm -d -p 18080:8080 --name pigloros-pin-check pigloros-gateway:pin-check
   curl -fsS http://localhost:18080/health
   docker stop pigloros-pin-check
   ```

4. Include the upstream release or digest source in the pull request review.

Cargo builds in `Dockerfile` use `--locked`, so the image build fails if
`Cargo.lock` does not resolve the workspace dependencies.

## Third-party notice bundle

Binary distributions must carry the upstream licence texts and notices of
everything they link (#545, from the #539 licence review). The reusable
workflow `.github/workflows/third-party-notices.yml` generates them as the
`third-party-notices` artifact: `THIRD-PARTY-NOTICES.txt` plus the
`third-party-notices.json` index. CI calls it on every Rust-affecting change,
and the core stage and `ci-gate` require it to pass.

The bundle covers:

- **Workspace crates.** The non-dev dependency graph of every workspace
  binary on `x86_64-unknown-linux-gnu`, from `Cargo.lock`. This includes
  the Wasmtime tree that `pos-plugin-host` links. `cargo about generate
  --workspace --all-features` with `about.toml` scans the whole workspace,
  which is a superset of each binary's graph.
- **Guest crates.** The crates in each Rust guest fixture's own `Cargo.lock`
  under `plugins/community/examples`, on `wasm32-unknown-unknown`, using
  `third_party/about-guest.toml`.
- **Rust std's crates.io dependencies.** The Rust guests link `std`, which
  brings crates.io crates such as `dlmalloc` and `hashbrown`. The generator
  runs cargo-about on the toolchain's rust-src `library/std` for
  `wasm32-unknown-unknown`. It uses the features the Rust release builds std
  with, which are bootstrap's defaults `backtrace` and `panic-unwind`.
  Before that run, it checks that rust-src's `library/Cargo.lock` and
  `library/std/Cargo.toml` equal the files at the pinned Rust 1.97.1 commit.
  Every crate in that graph must also ship as a `wasm32-unknown-unknown`
  rlib in the sysroot. The sysroot's other wasm32 rlibs must equal the
  reviewed `other_rlibs` list in the manifest. For Rust 1.97.1 that list is
  `compiler_builtins`, which the Rust component covers, and crates that only
  `test` and `proc_macro` use, which the guests do not link. A toolchain bump
  that ships a new rlib fails until it is reviewed.
- **Non-Cargo fixture components.** The parts that the committed
  compatibility fixtures statically contain:
  - wasi-libc, including the CC0 dlmalloc, MIT musl and BSD-2-Clause
    cloudlibc parts;
  - the BLAKE3 C sources;
  - LLVM compiler-rt;
  - Rust core, alloc and compiler-builtins;
  - wit-bindgen 0.61.1, whose generated C bindings the C guest links.

  Their texts live in `third_party/notices/`. `manifest.toml` there records,
  for each text, the upstream repository, tag or submodule pin, commit, path
  and SHA-256. It also maps every committed fixture to the components and
  guest lockfiles it contains.

The generator is `cargo-about` 0.9.2, pinned exactly, plus
`scripts/third_party_notices.py`. The job fails when:

- a crate's licence is unknown or not accepted;
- a crate or component has no licence text;
- a committed text differs from its upstream file at the recorded commit;
- a tag or submodule no longer resolves to the recorded commit;
- a fixture or guest lockfile is not mapped;
- the `about.toml` or `about-guest.toml` accepted lists drift from the
  `deny.toml` allow list and its crate-scoped exceptions.

The reusable workflow accepts `scope: gateway`; the default `workspace` scope
and its artifact are unchanged. Gateway scope selects the registry packages
from the native `piglor-gateway` release build, including build dependencies,
and retains the pinned shared Rust runtime source notices. It includes no guest
graphs, fixture mappings or unrelated workspace crates. It returns the same
`third-party-notices` artifact and index schema, so callers choose one scope
per invocation.

Gateway scope starts with the licensed workspace report, then binds selection
to Cargo 1.97.1's `build --locked --release --bin piglor-gateway --unit-graph`
output. Its version, gateway root, release profile and complete reachable units
are checked; selected package names, versions and registry sources must match
`Cargo.lock`. Cargo metadata supplies identities, not feature reachability.
The unit-graph command only prints build metadata. Its pinned unstable interface
uses `RUSTC_BOOTSTRAP=1` on that command alone, as the existing std report does.
A toolchain or graph-format change must preserve these checks. Missing selected
crates, licence text, locked identity or graph inputs fail generation.

Never edit a notice text by hand. To bump a component, update its pin in
`install-tools.sh` or the guest toolchain, re-fetch every file from the new
upstream commit, and update the manifest in the same reviewed change.

**Release requirement.** No binary release workflow exists today: `deploy.yml`
publishes only the `piglor-gateway` image, which links neither
`pos-plugin-host` nor the fixtures. Any future workflow that releases
`pos-plugin-worker` (the only binary that links `pos-plugin-host`) or the
compatibility fixtures must:

1. call `third-party-notices.yml` as a required job;
2. ship the `third-party-notices` artifact from the same commit with the
   release.

### Gateway release bundle

`scripts/package_gateway.py` puts the same workspace-scope `third-party-notices`
artifact into the bundle's `closure/notices/`, so the notices also cover the
reference evaluator the closure holds. The ci `reference-evaluator-release` job
assembles and verifies the bundle and publishes nothing outside the run.

### Gateway image

The `piglor-gateway` image ships the same bundle (#798) at
`/usr/share/doc/piglor-gateway/third-party/`: `THIRD-PARTY-NOTICES.txt` and
`third-party-notices.json`, readable by the image's `appuser`.

- `deploy.yml` calls `third-party-notices.yml` as a job that `build-and-push`
  needs, so an unknown or unaccepted licence, a missing licence text or a
  failed generation stops the deployment before any image is built or pushed.
- The job downloads the artifact with `actions/download-artifact` (pinned to
  the v7.0.0 commit, the same major version as `upload-artifact` v7.0.1) into
  `third-party-notices/` in the build context, where `.dockerignore` allows it.
  The `Dockerfile` copies it from there, so a build without the bundle fails.
- `scripts/check-gateway-image-notices.sh` checks the built image before the
  smoke test and the push.
- The ci `docker-build` job builds the same image without pushing and runs the
  same check. `scripts/test_deploy_workflow_policy.py` pins the `deploy.yml`
  contract, which cannot run outside a manual dispatch.
- Existing image callers still choose the default workspace-wide superset.
  They can select `scope: gateway` when adopting the gateway-only mode (#1093).

## Images copied to this project's GHCR

`.github/pinned-images.txt` lists images that
`scripts/mirror_pinned_images.py` copies, as their whole multi-arch index and
with their digests unchanged, to `ghcr.io/arceushui/pigloros/base/<name>`. The
copies are public, and public visibility cannot be undone: list only images the
project may redistribute, unchanged. The `mirror images` workflow publishes
`main` only: on a push that changes the list, or by hand. It never runs on
`pull_request`. That holds for the reviewed workflow file: a run dispatched on
a branch uses that branch's copy of it.

GitHub publishes no rate limit for GHCR.

A pin moves in two pull requests, because `main` publishes the new image only
after the first one merges, and CI cannot pull it before. Adding an image is the
same, with no old row to drop.

1. Resolve the digest (step 2 of the update procedure above).
2. First pull request: add a row for the new digest under the same name, keeping
   the old row, and update the approved rows in
   `scripts/test_mirror_pinned_images.py`. Merging it publishes the image.
3. After the `mirror images` run succeeds, second pull request: switch every
   reference to the new digest, and drop the old row from the list and the
   approved rows.

A name may have several rows, but no digest and no copy tag twice.

The copy is tagged `<tag>-<first 12 hex of the digest>`, so an old pin keeps its
tag, and a tag holding another digest is never overwritten. The run succeeds
only when every listed copy, with every manifest of its index, is in place and
readable without a login. A new package may start private; the failed run names
its settings page, where an owner makes it public once; then run the workflow
again.

A source or GHCR may rate-limit the script (`429 Too Many Requests`), also on
the read without a login. It then tries that image again after waits of 1 to 5 minutes, 16.5 minutes in all, and
goes on with the other images meanwhile. Layers already pushed to GHCR are not
fetched again, so each try has less left to do, and so does a later run. No
other failure is retried, and one image's failure does not stop the others.

BuildKit's own image has no automatic update. Pick a release from
<https://github.com/moby/buildkit/releases> and move the `buildkit` line as
above.
