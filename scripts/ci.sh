#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> trunk check (rust-test-policy: coverage(off) test-only; no ignore doctest fences)"
if command -v trunk >/dev/null 2>&1; then
  trunk check --all --ci --no-progress
else
  echo "WARNING: trunk not on PATH; running scripts/check-test-policy.sh fallback"
  bash "$ROOT/scripts/check-test-policy.sh"
fi

echo "==> world-client WASM contract and packaging/browser gate"
bash "$ROOT/scripts/test-check-world-client-wasm.sh"
bash "$ROOT/scripts/check-world-client-wasm.sh"

echo "==> pinned dependency policy"
bash "$ROOT/scripts/check-pinned-dependencies.sh"
bash "$ROOT/scripts/test-check-pinned-dependencies.sh"
python3 "$ROOT/scripts/check_image_sources.py" "$ROOT"
python3 "$ROOT/scripts/test_check_image_sources.py"
python3 "$ROOT/scripts/test_mirror_pinned_images.py"
echo "==> CI workflow policy"
python3 "$ROOT/scripts/test_ci_workflow_policy.py"
python3 "$ROOT/scripts/test_affected_packages.py"
python3 "$ROOT/scripts/test_deploy_workflow_policy.py"

echo "==> advisory benchmark comparator"
python3 "$ROOT/scripts/test_compare_memory_store_benchmarks.py"

echo "==> ASan CI policy"
bash "$ROOT/scripts/check-asan-ci-policy.sh"
python3 "$ROOT/scripts/test_check_asan_ci_policy.py"

echo "==> PMF1 golden vectors match their independent generator"
python3 "$ROOT/scripts/generate_pmf1_golden_vectors.py" --check

echo "==> Plugin conformance fixtures match their independent generator"
python3 "$ROOT/scripts/generate_plugin_conformance_fixtures.py" --check
python3 "$ROOT/scripts/check_plugin_conformance_expected.py"
python3 "$ROOT/scripts/test_check_plugin_conformance_expected.py"

echo "==> metric conformance fixtures match their independent generator"
python3 "$ROOT/scripts/generate_metric_conformance_fixtures.py" --check

echo "==> replay conformance fixtures match their independent generator"
python3 "$ROOT/scripts/generate_replay_conformance_fixtures.py" --check

echo "==> erasure conformance cases and recorded artifacts match their independent generator"
python3 "$ROOT/scripts/generate_erasure_conformance_fixtures.py" --check

echo "==> gateway conformance fixtures match their independent generator"
python3 "$ROOT/scripts/generate_gateway_conformance_fixtures.py" --check
python3 "$ROOT/scripts/check_gateway_contract.py"
python3 "$ROOT/scripts/test_check_gateway_contract.py"
python3 "$ROOT/scripts/test_air_gapped_seccomp_exec.py"

echo "==> owner-bridge codec vectors match their independent generator"
python3 "$ROOT/scripts/owner_bridge_vectors.py" --check

echo "==> owner-bridge WebAuthn fixture matches its independent generator"
python3 "$ROOT/scripts/owner_bridge_webauthn_fixtures.py" --check

echo "==> MemoryStore benchmark CI policy"
python3 "$ROOT/scripts/check_memory_store_benchmark_ci_policy.py"
python3 "$ROOT/scripts/test_check_memory_store_benchmark_ci_policy.py"

echo "==> Plugin trust and composition fallback registries, fixture instant and adapter documentation policy"
python3 "$ROOT/scripts/check_plugin_trust_registry_impls.py"
python3 "$ROOT/scripts/test_check_plugin_trust_registry_impls.py"
python3 "$ROOT/scripts/check_composition_fallback_registry_impls.py"
python3 "$ROOT/scripts/test_check_composition_fallback_registry_impls.py"
python3 "$ROOT/scripts/check_fixture_instant_confinement.py"
python3 "$ROOT/scripts/test_check_fixture_instant_confinement.py"
python3 "$ROOT/scripts/check_plugin_adapter_docs.py"
python3 "$ROOT/scripts/test_check_plugin_adapter_docs.py"

echo "==> cargo-crap CI policy"
python3 "$ROOT/scripts/check_cargo_crap_ci_policy.py"
python3 "$ROOT/scripts/test_check_cargo_crap_ci_policy.py"
python3 "$ROOT/scripts/test_check_cargo_crap_report.py"
python3 "$ROOT/scripts/test_coverage_json_to_lcov.py"

echo "==> cargo deny (dependency policy)"
if command -v cargo-deny >/dev/null 2>&1; then
  cargo deny --locked check
else
  echo "WARNING: cargo-deny not on PATH; skipping (install: cargo install cargo-deny)"
fi

echo "==> cargo shear (dependency and source layout policy)"
if command -v cargo-shear >/dev/null 2>&1; then
  cargo shear --deny-warnings
else
  echo "WARNING: cargo-shear not on PATH; skipping (install: cargo install cargo-shear)"
fi

echo "==> disabled feature isolation"
cargo check --workspace --all-targets --no-default-features --locked

echo "==> fmt"
cargo fmt --all -- --check

echo "==> rustdoc (warnings denied)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked

echo "==> test (--include-ignored)"
# Run ignored tests too so #[ignore] cannot silently skip a path. Hosted CI runs
# the same tests through cargo-nextest; libtest keeps this script nextest-free.
test_log="$(mktemp)"
coverage_json=""
cleanup() {
  rm -f -- "$test_log"
  if [[ -n "$coverage_json" ]]; then
    rm -f -- "$coverage_json"
  fi
}
trap cleanup EXIT
cargo test --workspace --all-features --locked -- --include-ignored 2>&1 | tee "$test_log"
bash "$ROOT/scripts/assert-no-ignored-in-test-summary.sh" "$test_log"

echo "==> clippy"
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings -W clippy::pedantic

echo "==> staged reducer purity guard (ADR-113 §7)"
bash "$ROOT/scripts/check-reducer-purity-guard.sh"

# Coverage floor: production code is fully instrumented (coverage(off) is test-only).
# Unnecessary code is deleted/simplified rather than left as dead branches.
echo "==> coverage (99% lines + 99% regions)"
export RUSTC_BOOTSTRAP=1
cargo llvm-cov --workspace --all-features --locked --summary-only \
  --fail-under-lines 99 \
  --fail-under-regions 99 \
  -- --include-ignored
if command -v covgate >/dev/null 2>&1; then
  if [[ "$(covgate --version)" != "covgate 0.2.0" ]]; then
    echo "ERROR: covgate 0.2.0 is required for the new-code coverage gate" >&2
    exit 1
  fi
  coverage_json="$(mktemp)"
  cargo llvm-cov report --json --output-path "$coverage_json"
  covgate check "$coverage_json" \
    --base "${DIFF_COVERAGE_BASE:-origin/main}" \
    --no-github-summary
else
  echo "ERROR: covgate is required for the new-code coverage gate" >&2
  echo "Install it with: cargo install covgate --version 0.2.0 --locked" >&2
  exit 1
fi

echo "==> CI gates OK"
