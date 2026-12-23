#!/usr/bin/env bash
# Diagnostic only: time the same test build with separate and merged programs.
set -euo pipefail
crates=(pos-core)
packages=()
for crate in "${crates[@]}"; do packages+=(-p "$crate"); done
common=("${packages[@]}" --all-features --locked)
build_flags=()
export RUSTFLAGS="--cap-lints warn"
if [[ "$FLAVOUR" == asan ]]; then
  export RUSTFLAGS="--cap-lints warn -Z sanitizer=address"
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$GITHUB_WORKSPACE/scripts/asan/serial-link.sh"
  build_flags=(-Z build-std --target x86_64-unknown-linux-gnu)
fi
build() { cargo nextest run "${common[@]}" "${build_flags[@]}" --tests --no-run; }
timed() {
  cargo clean "${packages[@]}" "${build_flags[@]:2}" >/dev/null 2>&1
  local start end programs size
  start=$(date +%s)
  build >"$RUNNER_TEMP/build.log" 2>&1 || { grep -E -A12 "^(error|warning: unused)" "$RUNNER_TEMP/build.log" | head -n 150; exit 1; }
  end=$(date +%s)
  programs=$(cargo nextest list "${common[@]}" "${build_flags[@]}" --tests --message-format json 2>/dev/null >"$RUNNER_TEMP/list.json"; python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["rust-suites"]), d["test-count"])' "$RUNNER_TEMP/list.json")
  size=$(python3 -c 'import json,os,sys; d=json.load(open(sys.argv[1])); print(sum(os.path.getsize(s["binary-path"]) for s in d["rust-suites"].values())//1048576)' "$RUNNER_TEMP/list.json")
  echo "RESULT $FLAVOUR $1 seconds=$((end - start)) programs_and_tests=$programs size_mib=$size"
}
run_tests() {
  [[ "$FLAVOUR" == plain ]] || return 0
  cargo nextest run "${common[@]}" --tests --run-ignored all --no-fail-fast 2>&1 | grep -E 'Summary|FAIL|SIG' | head -n 40 | sed "s/^/RESULT $1 /" || true
}
build 2>&1 | tail -n 2
cp -r crates "$RUNNER_TEMP/separate"
python3 diag/to_suite.py crates/pos-core --keep key_registry_guarded_read_public
cp -r crates "$RUNNER_TEMP/merged"
use() {
  for crate in "${crates[@]}"; do
    rm -rf "crates/$crate"
    cp -r "$RUNNER_TEMP/$1/$crate" "crates/$crate"
  done
}
timed merged-1
run_tests merged
use separate
timed separate-1
use merged
timed merged-2
use separate
timed separate-2
run_tests separate
use merged
timed merged-3
use separate
timed separate-3
