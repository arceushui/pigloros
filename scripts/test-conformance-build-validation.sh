#!/usr/bin/env bash
set -euo pipefail

profile="fixtures/conformance/profiles/artifact-integrity/profile.json"
provider="fixtures/conformance/providers/artifact-integrity/provider.json"
blake_inventory="fixtures/conformance/BLAKE3SUMS"
sha_inventory="fixtures/conformance/SHA256SUMS"
backup_root="$(mktemp -d)"
replacement="$(mktemp)"
log="$(mktemp)"
negative_target="$(mktemp -d)"
release_table="$(mktemp -d)"
auxiliary_source="fixtures/conformance/inputs/artifact-integrity/auxiliary-control.pcw2"

restore_fixture() {
  cp -- "${backup_root}/profile.json" "${profile}"
  cp -- "${backup_root}/provider.json" "${provider}"
  cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
  cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
  rm -rf -- "${backup_root}" "${negative_target}" "${release_table}"
  rm -f -- "${replacement}" "${log}" "${auxiliary_source}"
}
trap restore_fixture EXIT

cp -- "${profile}" "${backup_root}/profile.json"
cp -- "${provider}" "${backup_root}/provider.json"
cp -- "${blake_inventory}" "${backup_root}/BLAKE3SUMS"
cp -- "${sha_inventory}" "${backup_root}/SHA256SUMS"

# The release table input, checked while the fixtures are unchanged. A test
# writes a throwaway valid table, a build embeds exactly its bytes, and editing
# one input file afterwards fails the next build in the same target directory.
check_release_table() {
  PIGLOROS_RELEASE_TABLE_DIR="${release_table}" CARGO_TARGET_DIR="${negative_target}" \
    cargo check -p pos-conformance --locked >"${log}" 2>&1
}

PIGLOROS_TEST_RELEASE_TABLE_OUT="${release_table}" \
  cargo test --locked -p pos-conformance --test release_table_public \
  a_valid_table_returns_the_exact_bytes_per_row
if ! check_release_table; then
  echo "pos-conformance build rejected a valid release table" >&2
  cat "${log}" >&2
  exit 1
fi
embedded_row="$(find "${negative_target}" -path '*/out/release_table_0.epf1' | head -n 1)"
[[ -n "${embedded_row}" ]] || {
  echo "pos-conformance build does not embed the release table" >&2
  exit 1
}
row_index=0
for row in live-local-v1.local live-air-gapped-v1.air-gapped replay-v1.local \
  replay-v1.air-gapped deterministic-local-v1.local \
  deterministic-air-gapped-v1.air-gapped; do
  cmp -- "$(dirname "${embedded_row}")/release_table_${row_index}.epf1" \
    "${release_table}/${row}.epf1" || {
    echo "pos-conformance embedded release table bytes differ from the input: ${row}" >&2
    exit 1
  }
  row_index=$((row_index + 1))
done
sed -i 's/"signing_root_version":1/"signing_root_version":2/' \
  "${release_table}/live-local-v1.local.md"
if check_release_table; then
  echo "pos-conformance build accepted a release table with another signing root version" >&2
  exit 1
fi
grep -Fq "the signing key ID or root version is not allowed" "${log}" || {
  echo "pos-conformance build rejected the broken release table for the wrong reason" >&2
  cat "${log}" >&2
  exit 1
}

jq '.fixtures[0].claim_layer = "replay-conformance"' "${profile}" >"${replacement}"
mv -- "${replacement}" "${profile}"

replace_inventory_digest() {
  local inventory="$1"
  local digest="$2"
  local relative="$3"
  awk -v digest="${digest}" -v relative="${relative}" \
    '$2 == relative { print digest "  " relative; next } { print }' \
    "${inventory}" >"${replacement}"
  mv -- "${replacement}" "${inventory}"
}

refresh_inventory_digest() {
  local source="$1"
  local relative="$2"
  replace_inventory_digest "${blake_inventory}" \
    "$(b3sum "${source}" | awk '{print $1}')" "${relative}"
  replace_inventory_digest "${sha_inventory}" \
    "$(sha256sum "${source}" | awk '{print $1}')" "${relative}"
  replace_inventory_digest "${sha_inventory}" \
    "$(sha256sum "${blake_inventory}" | awk '{print $1}')" BLAKE3SUMS
}

refresh_inventory_digest "${profile}" "profiles/artifact-integrity/profile.json"

# The materialization step builds this crate immediately before this negative
# control. A fresh hosted target directory proves the build script evaluates
# the mutated source rather than any generated catalog retained by Cargo.
if CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
  echo "pos-conformance build accepted a fixture with a mismatched claim layer" >&2
  exit 1
fi
grep -Fq "claim layer does not match its profile" "${log}" || {
  echo "pos-conformance build rejected the fixture for the wrong reason" >&2
  cat "${log}" >&2
  exit 1
}

cp -- "${backup_root}/profile.json" "${profile}"
cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
jq '.package_support.licence = "support/NOTICE" |
    .package_support.notices = "support/LICENSE"' \
  "${provider}" >"${replacement}"
mv -- "${replacement}" "${provider}"
refresh_inventory_digest "${provider}" "providers/artifact-integrity/provider.json"
if CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
  echo "pos-conformance build accepted provider support paths with swapped roles" >&2
  exit 1
fi
grep -Fq "provider package support paths do not match their declared roles" "${log}" || {
  echo "pos-conformance build rejected swapped provider support roles for the wrong reason" >&2
  cat "${log}" >&2
  exit 1
}

cp -- "${backup_root}/provider.json" "${provider}"
cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
jq '.abi_minor = 65535' "${provider}" >"${replacement}"
mv -- "${replacement}" "${provider}"
refresh_inventory_digest "${provider}" "providers/artifact-integrity/provider.json"
if CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
  echo "pos-conformance build accepted a provider ABI minor without downgrade headroom" >&2
  exit 1
fi
grep -Fq "provider manifest does not match profile claim layer" "${log}" || {
  echo "pos-conformance build rejected the maximum provider ABI minor for the wrong reason" >&2
  cat "${log}" >&2
  exit 1
}

cp -- "${backup_root}/provider.json" "${provider}"
cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
jq '.fixture_adapter.id = "opaque-provider-v1" |
    .auxiliary.positive = [{
      path: "inputs/artifact-integrity/missing-control.pcw2",
      media_type: "application/octet-stream"
    }]' "${provider}" >"${replacement}"
mv -- "${replacement}" "${provider}"
refresh_inventory_digest "${provider}" "providers/artifact-integrity/provider.json"
if CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
  echo "pos-conformance build accepted an auxiliary path outside the source inventory" >&2
  exit 1
fi
grep -Fq "auxiliary path is not an inventoried source" "${log}" || {
  echo "pos-conformance build rejected the missing auxiliary source for the wrong reason" >&2
  cat "${log}" >&2
  exit 1
}

for auxiliary_edit in 'del(.auxiliary.positive)' '.auxiliary.unknown = []' \
  '.auxiliary.positive = [{path: "inputs/artifact-integrity/json.pcw2", media_type: "application/octet-stream"}]'; do
  cp -- "${backup_root}/provider.json" "${provider}"
  cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
  cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
  jq "${auxiliary_edit}" "${provider}" >"${replacement}"
  mv -- "${replacement}" "${provider}"
  refresh_inventory_digest "${provider}" "providers/artifact-integrity/provider.json"
  if CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
    echo "pos-conformance build accepted an invalid auxiliary declaration: ${auxiliary_edit}" >&2
    exit 1
  fi
  grep -Fq "provider manifest does not match profile claim layer" "${log}" || {
    echo "pos-conformance build rejected the auxiliary declaration for the wrong reason: ${auxiliary_edit}" >&2
    cat "${log}" >&2
    exit 1
  }
done

add_inventory_entry() {
  local source="$1"
  local relative="$2"
  printf '%s  %s\n' "$(b3sum "${source}" | awk '{print $1}')" "${relative}" >>"${blake_inventory}"
  printf '%s  %s\n' "$(sha256sum "${source}" | awk '{print $1}')" "${relative}" >>"${sha_inventory}"
  replace_inventory_digest "${sha_inventory}" \
    "$(sha256sum "${blake_inventory}" | awk '{print $1}')" BLAKE3SUMS
}

cp -- "${backup_root}/provider.json" "${provider}"
cp -- "${backup_root}/BLAKE3SUMS" "${blake_inventory}"
cp -- "${backup_root}/SHA256SUMS" "${sha_inventory}"
printf 'auxiliary control composite\n' >"${auxiliary_source}"
jq '.fixture_adapter.id = "opaque-provider-v1" |
    .auxiliary.positive = [{
      path: "inputs/artifact-integrity/auxiliary-control.pcw2",
      media_type: "application/octet-stream"
    }]' "${provider}" >"${replacement}"
mv -- "${replacement}" "${provider}"
refresh_inventory_digest "${provider}" "providers/artifact-integrity/provider.json"
add_inventory_entry "${auxiliary_source}" "inputs/artifact-integrity/auxiliary-control.pcw2"
if ! CARGO_TARGET_DIR="${negative_target}" cargo check -p pos-conformance --locked >"${log}" 2>&1; then
  echo "pos-conformance build rejected an inventoried auxiliary member" >&2
  cat "${log}" >&2
  exit 1
fi
embedded_catalog="$(
  grep -Frl --include=conformance_fixture_catalog.rs -- 'aux/0.bin' "${negative_target}" | head -n 1
)"
[[ -n "${embedded_catalog}" ]] || {
  echo "pos-conformance catalog does not embed the auxiliary member" >&2
  exit 1
}
cmp -- "$(dirname "${embedded_catalog}")/aux/0.bin" "${auxiliary_source}" || {
  echo "pos-conformance embedded auxiliary bytes differ from the verified source" >&2
  exit 1
}

echo "pos-conformance build rejected invalid claim, support-role, downgrade-headroom, auxiliary, and release table inputs"
