#!/usr/bin/env bash
# Diagnostic only: time the same test build with separate and merged programs.
set -euo pipefail
crates=(pos-core pos-store pos-runtime)
packages=()
for crate in "${crates[@]}"; do packages+=(-p "$crate"); done
common=("${packages[@]}" --all-features --locked)
build_flags=()
if [[ "$FLAVOUR" == asan ]]; then
  export RUSTFLAGS="-Z sanitizer=address"
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$GITHUB_WORKSPACE/scripts/asan/serial-link.sh"
  build_flags=(-Z build-std --target x86_64-unknown-linux-gnu)
fi
build() { cargo nextest run "${common[@]}" "${build_flags[@]}" --tests --no-run; }
timed() {
  cargo clean "${packages[@]}" "${build_flags[@]:2}" >/dev/null 2>&1
  local start end programs size
  start=$(date +%s)
  build 2>&1 | tail -n 40
  end=$(date +%s)
  programs=$(cargo nextest list "${common[@]}" "${build_flags[@]}" --tests --message-format json 2>/dev/null >"$RUNNER_TEMP/list.json"; python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["rust-suites"]), d["test-count"])' "$RUNNER_TEMP/list.json")
  size=$(python3 -c 'import json,os,sys; d=json.load(open(sys.argv[1])); print(sum(os.path.getsize(s["binary-path"]) for s in d["rust-suites"].values())//1048576)' "$RUNNER_TEMP/list.json")
  echo "RESULT $FLAVOUR $1 seconds=$((end - start)) programs_and_tests=$programs size_mib=$size"
}
run_tests() {
  [[ "$FLAVOUR" == plain ]] || return 0
  cargo nextest run "${common[@]}" --tests --run-ignored all --no-fail-fast 2>&1 | grep -E 'Summary|FAIL|SIG' | head -n 40 | sed "s/^/RESULT $1 /" || true
}
build 2>&1 | tail -n 40
timed separate-1
run_tests separate
cp -r crates "$RUNNER_TEMP/crates-separate"
python3 diag/merge_tests.py "${crates[@]/#/crates/}"
timed merged-1
run_tests merged
for crate in "${crates[@]}"; do cp "crates/$crate/Cargo.toml" "$RUNNER_TEMP/$crate.merged.toml"; cp "$RUNNER_TEMP/crates-separate/$crate/Cargo.toml" "crates/$crate/Cargo.toml"; mv "crates/$crate/tests/merged_suite.rs" "$RUNNER_TEMP/$crate.suite.rs"; done
timed separate-2
for crate in "${crates[@]}"; do cp "$RUNNER_TEMP/$crate.merged.toml" "crates/$crate/Cargo.toml"; cp "$RUNNER_TEMP/$crate.suite.rs" "crates/$crate/tests/merged_suite.rs"; done
timed merged-2
