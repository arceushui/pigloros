#!/usr/bin/env bash
set -euo pipefail

fixture_root="${1:-fixtures/conformance}"
profile_root="${fixture_root}/profiles"
family_contract="${fixture_root}/support/fixture-family-contract.json"

command -v b3sum >/dev/null || {
  echo "b3sum is required to independently verify BLAKE3 authority digests" >&2
  exit 1
}
command -v jq >/dev/null || {
  echo "jq is required to validate conformance fixture JSON" >&2
  exit 1
}

if [[ ! -d "${fixture_root}/inputs" || ! -d "${fixture_root}/expected" || ! -d "${fixture_root}/oracles" || ! -d "${fixture_root}/providers" || ! -d "${fixture_root}/support" || ! -s "${family_contract}" ]]; then
  echo "missing conformance fixture directories under ${fixture_root}" >&2
  exit 1
fi

jq -e '
  (keys | sort) == (["families", "magic", "version"] | sort) and
  .magic == "FFM1" and .version == 1 and
  (.families | type == "array" and length > 0) and
  ([.families[].name] as $names |
    ($names | all(type == "string" and length > 0)) and
    ($names | unique | length == ($names | length))) and
  all(.families[];
    (keys | sort) == ([
      "failure_outcome", "name", "operation", "oracle", "redaction_state", "replay_claim"
    ] | sort) and
    (.operation == "required" or .operation == "optional") and
    (.oracle.kind == "canonical-output" or .oracle.kind == "namespaced-failure") and
    (if .oracle.kind == "namespaced-failure" then
       (.oracle | keys | sort) == (["code_id", "kind"] | sort) and
       (.oracle.code_id | type == "string" and length > 0)
     else
       (.oracle | keys) == ["kind"]
     end) and
    (.failure_outcome == "invalid-manifest" or
     .failure_outcome == "incompatible-profile" or
     .failure_outcome == "resource-limit-exceeded") and
    (.replay_claim == "exact" or
     .replay_claim == "exact-authoritative-with-redacted-views" or
     .replay_claim == "incompatible-profile") and
    (.redaction_state == "none" or .redaction_state == "redacted-views") and
    (has("input_with_operation") | not) and
    (has("input_without_operation") | not)
  )
' "${family_contract}" >/dev/null || {
  echo "invalid canonical fixture-family contract" >&2
  exit 1
}
family_names="$(jq -c '[.families[].name]' "${family_contract}")"
family_count="$(jq '.families | length' "${family_contract}")"

validate_json_fixture_adapter() {
  local provider_manifest="$1"
  jq -e --argjson family_names "${family_names}" '
    .fixture_adapter.id == "pigloros-json-v1" and
    (.fixture_adapter.config | keys | sort) == (["operations", "payloads"] | sort) and
    (.fixture_adapter.config.operations | keys | sort) == ($family_names | sort) and
    all(.fixture_adapter.config.operations[];
      . == null or (type == "string" and length > 0)) and
    (.fixture_adapter.config.payloads | keys | sort) == ($family_names | sort) and
    all(.fixture_adapter.config.payloads[];
      (keys - ["with_operation", "without_operation"] | length) == 0 and
      (.with_operation | type == "object") and
      ((has("without_operation") | not) or (.without_operation | type == "object"))) and
    all(.auxiliary[]?; . == []) and
    .artifact_media_types == {
      schema: "application/schema+json",
      payload: "application/json",
      oracle: "application/json",
      evidence_status: "application/json"
    }
  ' "${provider_manifest}" >/dev/null || {
    echo "invalid pigloros-json-v1 fixture adapter declaration: ${provider_manifest#"${fixture_root}/"}" >&2
    return 1
  }
}

# The 64-entry cap, the inputs/ prefix and the media-type pattern below are copies of
# DEFAULT_AUXILIARY_CAP and the rules in crates/pos-conformance/src/catalog_auxiliary.rs;
# build.rs, verify-conformance-fixtures.sh and generate-conformance-fixture-records.sh
# must agree.
validate_auxiliary_declaration() {
  local provider_manifest="$1"
  jq -e --argjson family_names "${family_names}" '
    (.auxiliary | type == "object") and
    ((.auxiliary | keys | sort) == ($family_names | sort)) and
    all(.auxiliary[];
      type == "array" and length <= 64 and
      all(.[];
        type == "object" and (keys | sort) == ["media_type", "path"] and
        (.path | type == "string" and
          test("^inputs/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$") and
          (split("/") | all(. != "." and . != ".."))) and
        (.media_type | type == "string" and length > 2 and length <= 127 and
          test("^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$"))) and
      ([.[].path] | unique | length) == length)
  ' "${provider_manifest}" >/dev/null || {
    echo "invalid provider auxiliary declaration: ${provider_manifest#"${fixture_root}/"}" >&2
    exit 1
  }
}

validate_fixture_adapter() {
  local provider_manifest="$1"
  local adapter_id
  adapter_id="$(jq -er '.fixture_adapter.id | select(type == "string" and length > 0)' "${provider_manifest}")" || {
    echo "provider fixture adapter declaration is missing or invalid: ${provider_manifest#"${fixture_root}/"}" >&2
    return 1
  }
  [[ "${adapter_id}" =~ ^[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*$ && ${#adapter_id} -le 64 ]] || {
    echo "provider fixture adapter id must be lowercase kebab-case: ${adapter_id}" >&2
    return 1
  }
  case "${adapter_id}" in
    pigloros-json-v1) validate_json_fixture_adapter "${provider_manifest}" ;;
    *)
      adapter="scripts/conformance-fixture-adapters/${adapter_id}.sh"
      [[ -f "${adapter}" ]] || {
        echo "unsupported provider fixture adapter: ${adapter_id}" >&2
        return 1
      }
      bash "${adapter}" validate "${provider_manifest}" "${family_contract}" || {
        echo "invalid ${adapter_id} fixture adapter declaration: ${provider_manifest#"${fixture_root}/"}" >&2
        return 1
      }
      ;;
  esac
}

declare -A non_json_provider_artifacts=()
declare -A auxiliary_input_paths=()
auxiliary_files=()
mapfile -t provider_manifest_paths < <(
  jq -r '.fixture_providers[].manifest' "${profile_root}"/*/profile.json | sort -u
)
provider_manifests=()
for manifest_path in "${provider_manifest_paths[@]}"; do
  [[ "${manifest_path}" == providers/*/provider.json && "${manifest_path}" != *".."* ]] || {
    echo "unsafe provider manifest path: ${manifest_path}" >&2
    exit 1
  }
  provider_manifests+=("${fixture_root}/${manifest_path}")
done
for provider_manifest in "${provider_manifests[@]}"; do
  validate_auxiliary_declaration "${provider_manifest}"
  validate_fixture_adapter "${provider_manifest}" || exit 1
  while IFS= read -r auxiliary_path; do
    auxiliary_input_paths["${fixture_root}/${auxiliary_path}"]=1
    auxiliary_files+=("${fixture_root}/${auxiliary_path}")
  done < <(jq -r '.auxiliary[][].path' "${provider_manifest}")
  IFS=$'\t' read -r schema_media payload_media oracle_media evidence_media < <(
    jq -r '[.artifact_media_types.schema, .artifact_media_types.payload,
      .artifact_media_types.oracle, .artifact_media_types.evidence_status] | @tsv' "${provider_manifest}"
  )
  while IFS=$'\t' read -r schema input expected oracle; do
    [[ "${schema_media}" == "application/schema+json" ]] ||
      non_json_provider_artifacts["${fixture_root}/${schema}"]=1
    [[ "${payload_media}" == "application/json" ]] ||
      non_json_provider_artifacts["${fixture_root}/${input}"]=1
    [[ "${evidence_media}" == "application/json" ]] ||
      non_json_provider_artifacts["${fixture_root}/${expected}"]=1
    [[ "${oracle_media}" == "application/json" ]] ||
      non_json_provider_artifacts["${fixture_root}/${oracle}"]=1
  done < <(jq -r --arg manifest "${provider_manifest#"${fixture_root}/"}" '
    . as $profile |
    .fixture_providers[] | select(.manifest == $manifest).fixture_case_ids[] as $case_id |
    $profile.fixtures[] | select(.case_id == $case_id) |
    [.schema, .input, .expected, .oracle] | @tsv
  ' "${profile_root}"/*/profile.json)
done

matrix_path="${fixture_root}/matrix/execution-matrix.json"
authority_path="${fixture_root}/expected-authority/inventory.json"
draft_authority_path="${fixture_root}/support/draft-execution-authority.json"
[[ -s "${matrix_path}" && -s "${authority_path}" && -s "${draft_authority_path}" ]] || {
  echo "missing conformance inventory artifacts" >&2
  exit 1
}

matrix_lifecycle="$(jq -r '.lifecycle' "${matrix_path}")"
case "${matrix_lifecycle}" in
  Draft) ;;
  *)
    echo "invalid ADR-059 matrix lifecycle: ${matrix_lifecycle}" >&2
    exit 1
    ;;
esac

# The rows and modes whose cases may be marked executed are declared once in
# scripts/non_interference_executed_rows.json.
executed_rows_declaration="$(dirname -- "${BASH_SOURCE[0]}")/non_interference_executed_rows.json"
jq -e '(.rows | type == "array" and all(type == "string")) and .modes == ["L", "A", "R", "F"]' \
  "${executed_rows_declaration}" >/dev/null || {
  echo "invalid non-interference executed-row declaration" >&2
  exit 1
}
jq -e --arg matrix_lifecycle "${matrix_lifecycle}" \
  --slurpfile executed_rows "${executed_rows_declaration}" \
  '
  . as $root |
  ($root | keys | sort) == ([
    "case_count", "cases", "equality_predicates", "executed_case_count",
    "expected_result_policy", "lifecycle", "magic", "matrix_id", "mode_count",
    "row_count", "rows", "source", "variant_count", "version"
  ] | sort) and
  $root.magic == "NIM1" and $root.version == 1 and $root.lifecycle == $matrix_lifecycle and
  $root.row_count == 12 and $root.variant_count == 4 and $root.mode_count == 4 and
  $root.case_count == 192 and ($root.rows | length == 12) and
  ([$root.rows[].fixture_id] == [
    "NI-TOOL-001", "NI-CACHE-002", "NI-STATE-003", "NI-OBS-004",
    "NI-TIME-005", "NI-PUBLIC-006", "NI-EVAL-007", "NI-FORK-008",
    "NI-ARCHIVE-009", "NI-NET-010", "NI-SERVICE-011", "NI-CRASH-012"
  ]) and
  ([$root.rows[].fixture_id] | unique | length == 12) and
  ($root.equality_predicates | length == 12) and
  ([$root.equality_predicates[].fixture_id] == [$root.rows[].fixture_id]) and
  all($root.equality_predicates[];
    (keys | sort) == (["AuthEq", "OpEq", "PublicEq", "fixture_id"] | sort) and
    (.AuthEq | type == "string") and
    (.PublicEq | type == "string") and
    (.OpEq | type == "string")
  ) and
  ($root.cases | length == 192) and
  ([$root.cases[].case_id] | unique | length == 192) and
  all($root.rows[];
    (keys | sort) == ([
      "case_count", "channel", "classification", "equality", "executed_case_count",
      "fixture_id", "modes", "observable_surfaces", "sole_unauthorized_delta", "variants"
    ] | sort) and
    (.fixture_id | test("^NI-[A-Z]+-[0-9]{3}$")) and
    (.variants == ["S", "D", "W", "C"]) and
    (.modes == ["L", "A", "R", "F"]) and .case_count == 16 and
    (.executed_case_count | type == "number")) and
  all($root.cases[];
    (keys | sort) == ([
      "authority_fixture_id", "authority_result_digest", "case_id", "executed",
      "expected_result", "expected_result_digest", "fixture_id", "mode", "variant"
    ] | sort) and
    (.fixture_id | test("^NI-[A-Z]+-[0-9]{3}$")) and
    (.variant | IN("S", "D", "W", "C")) and
    (.mode | IN("L", "A", "R", "F")) and
    .case_id == ("\(.fixture_id)-\(.variant)-\(.mode)") and
    .authority_fixture_id == null and .authority_result_digest == null and
    if .executed == false then
      .expected_result_digest == null and .expected_result == null
    else
      # Only a case from a declared row and mode may be flipped, and only over its checked-in
      # NIA1. An executed case does not imply a pass.
      .executed == true and
      (.fixture_id | IN($executed_rows[0].rows[])) and
      (.mode | IN($executed_rows[0].modes[])) and
      (.expected_result_digest | type == "string" and test("^[0-9a-f]{64}$")) and
      (.expected_result | type == "object" and
        (keys == ["equal", "first_divergence", "nia1_content_digest"]) and
        .equal == true and .first_divergence == null and
        (.nia1_content_digest | type == "string" and test("^[0-9a-f]{64}$")))
    end)
  and .executed_case_count == ([$root.cases[] | select(.executed)] | length)
  and all($root.rows[]; . as $row | ([$root.cases[] | select(.fixture_id == $row.fixture_id)] | length == 16))
  and all($root.rows[]; . as $row |
    $row.executed_case_count == ([$root.cases[] | select(.fixture_id == $row.fixture_id and .executed)] | length))
' "${matrix_path}" >/dev/null || {
  echo "invalid ADR-059 matrix inventory" >&2
  exit 1
}

jq -e '
  (keys | sort) == (["digest_algorithm", "entries", "lifecycle", "magic", "source", "version"] | sort) and
  .magic == "W8H1" and .version == 1 and
  .lifecycle == "Draft" and
  .digest_algorithm == "BLAKE3-256" and
  (.entries | length == 11) and
  ([.entries[].fixture_id] == [
    "RPL-001", "PRF-001", "PRF-002", "DIV-001", "INV-001", "INV-002",
    "INV-003", "RES-001", "LIVE-001", "ERA-001", "SEC-001"
  ]) and
  ([.entries[].fixture_id] | unique | length == 11) and
  ([.entries[] | {
    fixture_id, execution_classes, profiles, expected_outcome
  }] == [
    {fixture_id: "RPL-001", execution_classes: ["RecordedReplay"], profiles: ["replay-v1"], expected_outcome: "VerifiedExact"},
    {fixture_id: "PRF-001", execution_classes: ["ProfileRecomputation"], profiles: ["deterministic-local-v1"], expected_outcome: "VerifiedExact"},
    {fixture_id: "PRF-002", execution_classes: ["CrossProfileConformance"], profiles: ["deterministic-air-gapped-v1", "deterministic-local-v1"], expected_outcome: "VerifiedExact"},
    {fixture_id: "DIV-001", execution_classes: ["ProfileRecomputation"], profiles: ["deterministic-local-v1"], expected_outcome: "Diverged"},
    {fixture_id: "INV-001", execution_classes: ["CrossProfileConformance", "ProfileRecomputation"], profiles: ["deterministic-air-gapped-v1", "deterministic-local-v1"], expected_outcome: "InvalidManifest"},
    {fixture_id: "INV-002", execution_classes: ["CrossProfileConformance", "ProfileRecomputation"], profiles: ["deterministic-air-gapped-v1", "deterministic-local-v1"], expected_outcome: "UnverifiableArtifactsMissing"},
    {fixture_id: "INV-003", execution_classes: ["CrossProfileConformance", "ProfileRecomputation"], profiles: ["deterministic-air-gapped-v1", "deterministic-local-v1"], expected_outcome: "IncompatibleProfile"},
    {fixture_id: "RES-001", execution_classes: ["ProfileRecomputation"], profiles: ["deterministic-local-v1"], expected_outcome: "ResourceLimitExceeded"},
    {fixture_id: "LIVE-001", execution_classes: ["LiveUnverified"], profiles: ["live-air-gapped-v1", "live-local-v1"], expected_outcome: "NonDeterministicAdmission"},
    {fixture_id: "ERA-001", execution_classes: ["RecordedReplay"], profiles: ["replay-v1"], expected_outcome: "OutcomePreservedReplayClaimDegraded"},
    {fixture_id: "SEC-001", execution_classes: ["CrossProfileConformance", "ProfileRecomputation"], profiles: ["deterministic-air-gapped-v1", "deterministic-local-v1"], expected_outcome: "TypedFailure"}
  ]) and
  all(.entries[];
    (keys | sort) == ([
      "execution_classes", "expected_outcome", "expected_result_digest",
      "expected_result_path", "fixture_bytes_digest", "fixture_bytes_path",
      "fixture_id", "materialization_status", "profiles"
    ] | sort) and
    (.fixture_bytes_path | type == "string" and
      test("^inputs/replay-conformance/[a-z-]+[.]json$")) and
    (.expected_result_path | type == "string" and
      test("^oracles/replay-conformance/[a-z-]+[.]json$")) and
    ((.fixture_bytes_path | ltrimstr("inputs/")) == (.expected_result_path | ltrimstr("oracles/"))) and
    (.fixture_bytes_digest | type == "string" and test("^[0-9a-f]{64}$")) and
    (.expected_result_digest | type == "string" and test("^[0-9a-f]{64}$")) and
    .materialization_status == "materialized"
  )
' "${authority_path}" >/dev/null || {
  echo "invalid #172 expected-authority inventory lifecycle or entries" >&2
  exit 1
}
# Every W8H1 entry is materialized, never executed. Its fixture bytes and expected result are the
# payload and oracle of one replay-conformance family; both digests are the BLAKE3 of those files,
# and the payload and oracle carry a sub-case with the entry's id.
while IFS=$'\t' read -r fixture_id fixture_bytes_path fixture_bytes_digest expected_result_path expected_result_digest; do
  for pair in "${fixture_bytes_path}:${fixture_bytes_digest}" "${expected_result_path}:${expected_result_digest}"; do
    member="${fixture_root}/${pair%%:*}"
    [[ -s "${member}" && "$(b3sum "${member}" | awk '{print $1}')" == "${pair##*:}" ]] || {
      echo "W8H1 entry ${fixture_id} does not bind ${pair%%:*}" >&2
      exit 1
    }
  done
  jq -e --arg fixture_id "${fixture_id}" \
    'any(.subcases[]; .fixture_id == $fixture_id)' "${fixture_root}/${fixture_bytes_path}" >/dev/null &&
    jq -e --arg fixture_id "${fixture_id}" \
      'any((.output.subcases // .subcases)[]; .fixture_id == $fixture_id)' \
      "${fixture_root}/${expected_result_path}" >/dev/null || {
    echo "W8H1 entry ${fixture_id} has no sub-case in ${fixture_bytes_path}" >&2
    exit 1
  }
done < <(jq -r '.entries[] | [.fixture_id, .fixture_bytes_path, .fixture_bytes_digest, .expected_result_path, .expected_result_digest] | @tsv' "${authority_path}")

jq -e '
  (keys | sort) == ([
    "authority_kind", "effective_timeline_position", "execution_profiles",
    "fixture_authority_key_id", "fixture_authority_public_key_hex", "lifecycle",
    "magic", "minimum_versions", "offline_valid_through",
    "previous_trust_policy_snapshot_digest", "replay_execution_profiles", "revoked_artifact_digests",
    "revoked_key_ids", "trust_policy_epoch", "trust_policy_id", "trust_roots", "version"
  ] | sort) and
  all(.execution_profiles[], .replay_execution_profiles[];
    (keys | sort) == ([
      "allowed_operational_differences", "architecture_rules", "artifact_rules",
      "capability_ids", "deterministic_budgets", "maximum_evaluator_version",
      "minimum_evaluator_version", "network_allowed", "numeric_rules",
      "previous_profile_digest", "profile_id", "reproducibility_classes",
      "scheduler_driver_order", "schemas_and_upcasters", "semantic_version", "tick_policy"
    ] | sort))
' "${draft_authority_path}" >/dev/null || {
  echo "invalid Draft authority declaration fields" >&2
  exit 1
}

authority_lifecycle="$(jq -r '.lifecycle' "${authority_path}")"
if [[ "${authority_lifecycle}" != "${matrix_lifecycle}" ]]; then
  echo "authority inventory and ADR-059 matrix lifecycles disagree" >&2
  exit 1
fi
authority_inventory_sha256="$(sha256sum "${authority_path}" | awk '{print $1}')"
matrix_blake3_digest="$(b3sum "${matrix_path}" | awk '{print $1}')"

exclude_auxiliary_inputs() {
  local prefix="$1" path
  while IFS= read -r path; do
    [[ -n "${auxiliary_input_paths[${prefix}${path}]+declared}" ]] || printf '%s\n' "${path}"
  done
}

mapfile -t inputs < <(find "${fixture_root}/inputs" -type f -print | sort | exclude_auxiliary_inputs "")
mapfile -t expected < <(find "${fixture_root}/expected" -type f -print | sort)
mapfile -t oracles < <(find "${fixture_root}/oracles" -type f -print | sort)

if (( ${#inputs[@]} < 49 || ${#inputs[@]} != ${#expected[@]} || ${#inputs[@]} != ${#oracles[@]} )); then
  echo "expected at least the 49 mandatory fixture triples with complete input/status/oracle parity" >&2
  exit 1
fi

mapfile -t profile_layers < <(
  find "${profile_root}" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | LC_ALL=C sort
)
if (( ${#profile_layers[@]} != 7 )); then
  echo "expected exactly seven public profile manifests" >&2
  exit 1
fi
declare -A profile_wire_codes=()
declare -A profile_ids=(
  [artifact-integrity]="pigloros.w8.artifact-integrity"
  [empirical-evaluation]="pigloros.w8.empirical-evaluation"
  [gateway-client-conformance]="pigloros.w8.gateway-client-seam"
  [knowledge-non-interference]="pigloros.w8.knowledge-non-interference"
  [metric-conformance]="pigloros.w8.metric-computation"
  [plugin-conformance]="pigloros.w8.plugin-host-seam"
  [replay-conformance]="pigloros.w8.replay"
)
declare -A profile_versions=([gateway-client-conformance]="2.0.0")
for layer in "${profile_layers[@]}"; do
  profile="${profile_root}/${layer}/profile.json"
  [[ -s "${profile}" ]] || {
    echo "missing public profile manifest for ${layer}" >&2
    exit 1
  }
  wire_code="$(jq -r '.wire_code' "${profile}")"
  [[ "${wire_code}" =~ ^[0-6]$ ]] && [[ -z "${profile_wire_codes[${wire_code}]:-}" ]] || {
    echo "invalid or duplicate public profile wire code for ${layer}" >&2
    exit 1
  }
  profile_wire_codes["${wire_code}"]=1
  jq -e \
    --arg layer "${layer}" \
    --arg profile_id "${profile_ids[${layer}]}" \
    --arg authority "expected-authority/inventory.json" \
    --arg authority_sha256 "${authority_inventory_sha256}" \
    --arg matrix "matrix/execution-matrix.json" \
    --arg matrix_lifecycle "${matrix_lifecycle}" \
    --arg matrix_blake3 "${matrix_blake3_digest}" \
    --arg profile_version "${profile_versions[${layer}]:-1.0.0}" \
    --argjson wire_code "${wire_code}" \
    --argjson matrix_size "$(wc -c < "${matrix_path}")" \
    --argjson family_names "${family_names}" \
    --argjson family_count "${family_count}" \
    '. as $profile |
     ((keys | sort) == (([
        "authority_inventory", "authority_inventory_sha256_digest", "bundle_modes",
        "claim_layer", "execution_profiles", "fixture_providers", "fixture_root",
        "fixtures", "normative_requirements", "profile_id", "semantic_version",
        "subject_adapter", "wire_code"
      ] + (if $layer == "knowledge-non-interference" then [
        "adr_059_execution_matrix", "adr_059_execution_matrix_blake3_digest",
        "adr_059_execution_matrix_status", "matrix", "matrix_blake3_digest", "matrix_size_bytes"
      ] else [] end)) | sort)) and
      .claim_layer == $layer and
      .profile_id == $profile_id and
      .wire_code == $wire_code and .fixture_root == $layer and
      .semantic_version == $profile_version and
      .normative_requirements == ("profiles/" + $layer + "/normative-requirements.md") and
      (.subject_adapter | type == "string" and length > 0) and
      .authority_inventory == $authority and .authority_inventory_sha256_digest == $authority_sha256 and
      (.execution_profiles | length == 2) and (.bundle_modes | length == 2) and
      (.fixture_providers | type == "array" and length > 0) and
      all(.fixture_providers[];
        (keys | sort) == (["fixture_case_ids", "manifest"] | sort) and
        (.manifest | type == "string" and startswith("providers/") and endswith("/provider.json")) and
        (.fixture_case_ids | type == "array" and length == $family_count and
          all(.[]; type == "string" and length > 0) and
          (unique | length) == length)) and
      ([.fixture_providers[].fixture_case_ids[]] | sort) == ([.fixtures[].case_id] | sort) and
      ([.fixture_providers[].fixture_case_ids[]] | unique | length) == ([.fixtures[].case_id] | length) and
      (.fixtures | length >= $family_count and length % $family_count == 0) and
      all(.fixtures[];
        (keys | sort) == (["case_id", "claim_layer", "expected", "family", "input", "oracle", "schema"] | sort)) and
      all(.fixtures[]; .claim_layer == $layer) and
      all(.fixture_providers[];
        . as $provider |
        [$provider.fixture_case_ids[] as $case_id | $profile.fixtures[] | select(.case_id == $case_id) | .family] == $family_names) and
      (if $layer == "knowledge-non-interference" then
        .adr_059_execution_matrix == $matrix and
        .adr_059_execution_matrix_blake3_digest == $matrix_blake3 and
        .adr_059_execution_matrix_status == $matrix_lifecycle and
        .matrix == $matrix and .matrix_size_bytes == $matrix_size and
        .matrix_blake3_digest == $matrix_blake3
       else
        (has("adr_059_execution_matrix") | not) and
        (has("adr_059_execution_matrix_blake3_digest") | not) and
        (has("adr_059_execution_matrix_status") | not) and
        (has("matrix") | not) and (has("matrix_size_bytes") | not) and
        (has("matrix_blake3_digest") | not)
       end)' \
    "${profile}" >/dev/null || {
    echo "invalid public profile manifest for ${layer}" >&2
    exit 1
  }
  while IFS= read -r provider_relative; do
    provider_manifest="${fixture_root}/${provider_relative}"
    [[ -s "${provider_manifest}" ]] || {
      echo "missing provider manifest for ${layer}: ${provider_relative}" >&2
      exit 1
    }
    jq -e --arg layer "${layer}" --argjson family_names "${family_names}" --argjson family_count "${family_count}" \
    '(keys | sort) == ([
       "abi_major", "abi_minor", "artifact_media_types", "claim_layer", "contract_version", "fixture_contracts",
       "auxiliary", "fixture_adapter", "package_path", "package_support", "provider_id", "schemas",
       "subject_adapter"
     ] | sort) and
     .claim_layer == $layer and
     (.provider_id | type == "string" and length > 0) and
     (.contract_version | type == "string" and length > 0) and
     (.abi_major | type == "number") and (.abi_minor | type == "number") and
     (.package_path | type == "string" and test("^[A-Za-z0-9._/-]+$") and
       startswith("/") == false and
       (split("/") | all(. != "" and . != "." and . != ".."))) and
     (.package_support | keys | sort) == ([
       "licence", "limitations", "notices", "sbom", "source_provenance"
     ] | sort) and
     all(.package_support[];
       type == "string" and test("^[A-Za-z0-9._/-]+$") and
       ((contains("..")) | not)) and
     ([.package_support[]] | unique | length) == 5 and
     (.artifact_media_types | keys | sort) == (["evidence_status", "oracle", "payload", "schema"] | sort) and
     all(.artifact_media_types[];
       type == "string" and length > 2 and length <= 127 and
       test("^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")) and
     (.subject_adapter | type == "string" and length > 0) and
     (.fixture_adapter | keys | sort) == (["config", "id"] | sort) and
     (.fixture_adapter.id | type == "string" and length > 0 and length <= 64 and
       test("^[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*$")) and
     (.fixture_adapter.config | type == "object") and
     (.auxiliary | type == "object") and
     (if .claim_layer == "plugin-conformance" then
        ([.fixture_contracts | to_entries[] | [.key, .value.watchdog_ms]] | sort) == [
          ["deletion-redaction", 600000], ["denied", 3000000],
          ["downgrade", 60000], ["independent-evaluation", 300000],
          ["malformed", 60000], ["positive", 1200000],
          ["resource-exhaustion", 1200000]
        ]
      else true end) and
     (.schemas | length == $family_count) and
     (.fixture_contracts | keys | sort) == ($family_names | sort) and
     all(.fixture_contracts[];
       ((keys - ["allowed_divergence"]) | sort) == (["deterministic_budget", "minimum_capability_ids", "network_allowed", "watchdog_ms"] | sort) and
       ((has("allowed_divergence") | not) or
         ((.allowed_divergence | keys | sort) == ["classification", "first_coordinate"] and
          (.allowed_divergence.classification | IN(
            "event-identity", "event-order", "canonical-bytes", "projection-checkpoint",
            "typed-failure", "artifact", "schema-or-upcaster"
          )) and
          (.allowed_divergence.first_coordinate | type == "string" and length > 0 and length <= 128))) and
       (.deterministic_budget | keys | sort) == ([
         "memory_bytes", "cpu_fuel", "host_calls", "event_count",
         "output_bytes", "storage_bytes", "execution_steps", "simulation_time_ns"
       ] | sort) and
       all(.deterministic_budget[]; type == "number" and . > 0 and floor == .) and
       (.watchdog_ms | type == "number" and . > 0 and floor == .) and
       (.network_allowed | type == "boolean") and
       (.minimum_capability_ids | type == "array") and
       all(.minimum_capability_ids[]; type == "string" and length > 0) and
       (.minimum_capability_ids == (.minimum_capability_ids | unique | sort))
     )' "${provider_manifest}" >/dev/null || {
      echo "invalid provider manifest for ${layer}: ${provider_relative}" >&2
      exit 1
    }
    subject_adapter="$(jq -r '.subject_adapter' "${provider_manifest}")"
    jq -e --arg subject_adapter "${subject_adapter}" '.subject_adapter == $subject_adapter' "${profile}" >/dev/null || {
      echo "profile subject adapter does not match provider ${provider_relative}: ${layer}" >&2
      exit 1
    }
  done < <(jq -r '.fixture_providers[].manifest' "${profile}")
  while IFS=$'\t' read -r case_id fixture_layer family schema_path input_path expected_path oracle_path; do
    family_metadata="$(jq -ce --arg family "${family}" '.families[] | select(.name == $family)' "${family_contract}")" || {
      echo "profile declares an unknown fixture family: ${case_id}" >&2
      exit 1
    }
    [[ -n "${family_metadata}" ]] || exit 1
    provider_relative="$(jq -r --arg case_id "${case_id}" '.fixture_providers[] | select(.fixture_case_ids | index($case_id)) | .manifest' "${profile}")"
    provider_manifest="${fixture_root}/${provider_relative}"
    declared_schema="$(jq -r --arg family "${family}" '.schemas[$family]' "${provider_manifest}")"
    [[ "${schema_path}" == "${declared_schema}" ]] || {
      echo "fixture schema is not owned by its declared provider: ${case_id}" >&2
      exit 1
    }
    for path in "${schema_path}" "${input_path}" "${expected_path}" "${oracle_path}"; do
      [[ "${path}" != /* && "${path}" != *".."* ]] || {
        echo "unsafe profile fixture path for ${layer}: ${path}" >&2
        exit 1
      }
      [[ -s "${fixture_root}/${path}" ]] || {
        echo "missing profile fixture for ${layer}: ${path}" >&2
        exit 1
      }
    done
    # Provider-owned bytes are opaque here. The current JSON provider adapter
    # validates their representation while generating the fixture records.
  done < <(jq -r '.fixtures[] | [.case_id, .claim_layer, .family, .schema, .input, .expected, .oracle] | @tsv' "${profile}")
done
for wire_code in {0..6}; do
  [[ -n "${profile_wire_codes[${wire_code}]:-}" ]] || {
    echo "missing public profile wire code ${wire_code}" >&2
    exit 1
  }
done

mapfile -t declared_inputs < <(
  for profile in "${profile_root}"/*/profile.json; do
    jq -r '.fixtures[].input' "${profile}"
  done | sort -u
)
mapfile -t declared_expected < <(
  for profile in "${profile_root}"/*/profile.json; do
    jq -r '.fixtures[].expected' "${profile}"
  done | sort -u
)
mapfile -t declared_oracles < <(
  for profile in "${profile_root}"/*/profile.json; do
    jq -r '.fixtures[].oracle' "${profile}"
  done | sort -u
)
if (( ${#declared_inputs[@]} < 49 || ${#declared_inputs[@]} != ${#declared_expected[@]} || ${#declared_inputs[@]} != ${#declared_oracles[@]} )); then
  echo "expected every mandatory and additional fixture triple to be declared exactly once" >&2
  exit 1
fi

mapfile -t actual_input_paths < <(
  find "${fixture_root}/inputs" -type f -printf 'inputs/%P\n' | sort |
    exclude_auxiliary_inputs "${fixture_root}/"
)
mapfile -t actual_expected_paths < <(find "${fixture_root}/expected" -type f -printf 'expected/%P\n' | sort)
mapfile -t actual_oracle_paths < <(find "${fixture_root}/oracles" -type f -printf 'oracles/%P\n' | sort)
if ! diff -u \
  <(printf '%s\n' "${actual_input_paths[@]}") \
  <(printf '%s\n' "${declared_inputs[@]}") >/dev/null ||
  ! diff -u \
  <(printf '%s\n' "${actual_expected_paths[@]}") \
  <(printf '%s\n' "${declared_expected[@]}") >/dev/null ||
  ! diff -u \
  <(printf '%s\n' "${actual_oracle_paths[@]}") \
  <(printf '%s\n' "${declared_oracles[@]}") >/dev/null; then
  echo "profile manifests do not declare the complete fixture inventory" >&2
  exit 1
fi

if [[ ! -s "${fixture_root}/SHA256SUMS" || ! -s "${fixture_root}/BLAKE3SUMS" ]]; then
  echo "missing conformance fixture digest inventory" >&2
  exit 1
fi

jq -e \
  --arg authority_lifecycle "${authority_lifecycle}" \
  --arg matrix_lifecycle "${matrix_lifecycle}" \
  --arg matrix_blake3 "${matrix_blake3_digest}" \
  --argjson matrix_executed "$(jq '.executed_case_count' "${matrix_path}")" '
  .authority_inventory.path == "expected-authority/inventory.json" and
  .authority_inventory.digest_algorithm == "SHA-256" and
  .authority_inventory.status == $authority_lifecycle and
  .adr_059_execution_matrix.path == "matrix/execution-matrix.json" and
  .adr_059_execution_matrix.digest_algorithm == "BLAKE3-256" and
  .adr_059_execution_matrix.blake3_digest == $matrix_blake3 and
  .adr_059_execution_matrix.status == $matrix_lifecycle and
  .adr_059_execution_matrix.executed_case_count == $matrix_executed
' "${fixture_root}/support/publication-review.json" >/dev/null || {
  echo "Draft authority handoff metadata is invalid" >&2
  exit 1
}

jq -e --arg authority_sha256 "${authority_inventory_sha256}" \
  '.authority_inventory.sha256_digest == $authority_sha256' \
  "${fixture_root}/support/publication-review.json" >/dev/null || {
  echo "profile-bound authority inventory digest is incorrect" >&2
  exit 1
}

(cd "${fixture_root}" && sha256sum --check --strict SHA256SUMS)
(cd "${fixture_root}" && b3sum --check BLAKE3SUMS)

mapfile -t blake3_paths < <(
  sed -E 's/^[0-9a-f]{64}  //' "${fixture_root}/BLAKE3SUMS" | sort
)
mapfile -t expected_blake3_paths < <(
  cd "${fixture_root}" &&
    find erasure expected-authority expected inputs matrix non-interference oracles profiles providers support \
      -type f -printf '%p\n' | sort
)
if ! diff -u \
  <(printf '%s\n' "${expected_blake3_paths[@]}") \
  <(printf '%s\n' "${blake3_paths[@]}") >/dev/null; then
  echo "BLAKE3SUMS does not cover the complete public fixture inventory" >&2
  exit 1
fi

# Non-interference evidence consists of a repository-test-only executor key declaration and the
# checked-in NIA1 artifacts, each named by its content address (the BLAKE3 of the artifact domain,
# a zero byte and the artifact bytes). Executed matrix cases name exactly those artifacts. The
# public verifier test checks that each file is accepted.
non_interference_root="${fixture_root}/non-interference"
jq -e '
  (keys | sort) == (["algorithm", "authority_kind", "evidence", "key_id", "public_key_hex"] | sort) and
  .algorithm == "Ed25519" and .authority_kind == "repository-test-fixture-only" and
  .evidence == "engineering-evidence" and
  .key_id == "pigloros.fixture.non-interference-executor" and
  (.public_key_hex | type == "string" and test("^[0-9a-f]{64}$"))
' "${non_interference_root}/executor.json" >/dev/null || {
  echo "invalid non-interference executor key declaration" >&2
  exit 1
}
mapfile -t non_interference_files < <(
  cd "${non_interference_root}" && find . -type f -printf '%P\n' | sort
)
mapfile -t executed_addresses < <(
  jq -r '.cases[] | select(.executed) | .expected_result.nia1_content_digest' "${matrix_path}" | sort
)
expected_non_interference_files=("executor.json")
for address in "${executed_addresses[@]}"; do
  expected_non_interference_files+=("executions/${address}.nia1")
done
if ! diff -u \
  <(printf '%s\n' "${expected_non_interference_files[@]}" | sort) \
  <(printf '%s\n' "${non_interference_files[@]}") >/dev/null; then
  echo "non-interference evidence does not match the executed matrix cases" >&2
  exit 1
fi
for address in "${executed_addresses[@]}"; do
  artifact="${non_interference_root}/executions/${address}.nia1"
  actual_address="$(
    { printf 'PiglorOS.NonInterference.ExecutionArtifact.v1\0'; cat -- "${artifact}"; } |
      b3sum | awk '{print $1}'
  )"
  [[ "${actual_address}" == "${address}" ]] || {
    echo "NIA1 file name is not its content address: executions/${address}.nia1" >&2
    exit 1
  }
done

# Erasure cases consist of generator-written cases.json and ERQ1 requests, one recorded
# executions.json and the recorded ERS1/ERC1/ERRJ1 artifacts, each named by its BLAKE3. The
# generator's --check verifies the records against the independently derived projection, and the
# public erasure conformance test re-executes every case.
erasure_root="${fixture_root}/erasure"
[[ -s "${erasure_root}/cases.json" && -s "${erasure_root}/executions.json" ]] || {
  echo "missing erasure conformance cases or recorded executions" >&2
  exit 1
}
while IFS= read -r -d '' erasure_file; do
  relative_path="${erasure_file#"${erasure_root}/"}"
  case "${relative_path}" in
    cases.json | executions.json | requests/*.erq1) ;;
    records/*.ers1 | records/*.erc1 | records/*.errj1)
      name="${relative_path#records/}"
      actual_address="$(b3sum --no-names "${erasure_file}")"
      [[ "${name%.*}" == "${actual_address}" ]] || {
        echo "erasure record is not named by its BLAKE3: ${relative_path}" >&2
        exit 1
      }
      ;;
    *)
      echo "unexpected erasure conformance file: ${relative_path}" >&2
      exit 1
      ;;
  esac
done < <(find -P "${erasure_root}" -type f -print0)

for input in "${inputs[@]}"; do
  relative_path="${input#"${fixture_root}/inputs/"}"
  expected_path="${fixture_root}/expected/${relative_path}"
  oracle_path="${fixture_root}/oracles/${relative_path}"
  [[ -f "${expected_path}" && -f "${oracle_path}" ]] || {
    echo "missing evidence-status or oracle pair for ${input}" >&2
    exit 1
  }
done

publishable_roots=(
  "${fixture_root}/erasure"
  "${fixture_root}/inputs"
  "${fixture_root}/expected"
  "${fixture_root}/oracles"
  "${fixture_root}/profiles"
  "${fixture_root}/matrix"
  "${fixture_root}/non-interference"
  "${fixture_root}/expected-authority"
  "${fixture_root}/providers"
  "${fixture_root}/support"
)
if [[ -d "${fixture_root}/published" ]]; then
  publishable_roots+=("${fixture_root}/published")
fi
secret_pattern='-----BEGIN[[:space:]]+[A-Z0-9 -]*PRIVATE KEY-----|"(api[_-]?key|apikey|password|credential|credentials|access[_-]?token|refresh[_-]?token|authorization|bearer[_-]?token|client[_-]?secret|subject[_-]?secret|private[_-]?key|privatekey|secret)([_-]?digest)?"[[:space:]]*:[[:space:]]*"[^"[:space:]]+"|(Bearer|Basic)[[:space:]]+[A-Za-z0-9._~+/=-]{16,}|(AKIA|ASIA)[0-9A-Z]{16}|(gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk_(live|test)_|AIza)[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
cbor_secret_args=()
for sensitive_name in api_key apikey password credential credentials access_token refresh_token \
  authorization bearer_token client_secret subject_secret private_key privatekey secret token; do
  for sensitive_key in "${sensitive_name}" "${sensitive_name}_digest"; do
    printf -v cbor_marker '%b%s' "\\$(printf '%03o' "$((96 + ${#sensitive_key}))")" "${sensitive_key}"
    cbor_secret_args+=(-e "${cbor_marker}")
  done
done

json_secret_query='
  def normalized: ascii_downcase | gsub("-"; "_");
  def sensitive:
    (normalized) as $key |
    $key == "api_key" or $key == "apikey" or $key == "password" or
    $key == "credential" or $key == "credentials" or
    $key == "access_token" or $key == "refresh_token" or
    $key == "authorization" or $key == "bearer_token" or
    $key == "client_secret" or $key == "subject_secret" or
    $key == "private_key" or $key == "privatekey" or
    $key == "secret" or $key == "token";
  def sensitive_digest:
    (normalized) as $key |
    ($key | endswith("_digest")) and
    (($key | sub("_digest$"; "")) | sensitive);
  def empty_sensitive_value:
    . == null or (type == "string" and . == "");
  # The evidence answer of a Decision Preview names, under "authorization", the consents each
  # subject rests on: ids only. Anything else under that name is still a secret.
  def consent_id:
    type == "string" and test("^([0-7][0-9A-HJKMNP-TV-Z]{25}|[{]consent[}])\\z");
  def consent_listing:
    type == "array" and length > 0 and all(.[];
      type == "object" and keys == ["consent_refs", "subject"] and
      (.subject == "preview" or .subject == "ensemble" or .subject == "fork") and
      (.consent_refs | type == "array" and all(.[]; consent_id)));
  def contains_secret:
    if type == "object" then
      any(to_entries[];
        ((.key | sensitive) and ((.value | empty_sensitive_value) | not) and
          ((.key == "authorization" and (.value | consent_listing)) | not)) or
        (.key | sensitive_digest) or
        (.value | contains_secret))
    elif type == "array" then
      any(.[]; contains_secret)
    else false
    end;
  contains_secret
'
for root in "${publishable_roots[@]}"; do
  while IFS= read -r -d '' symlink_path; do
    echo "symlinks are not allowed in public conformance fixtures: ${symlink_path}" >&2
    exit 1
  done < <(find -P "${root}" -type l -print0)

  while IFS= read -r -d '' json_file; do
    [[ -n "${non_json_provider_artifacts[${json_file}]+declared}" ]] && continue
    if jq -e "${json_secret_query}" "${json_file}" >/dev/null; then
      echo "forbidden secret material found in JSON fixture: ${json_file}" >&2
      exit 1
    else
      scan_status=$?
      if (( scan_status != 1 )); then
        echo "secret scan could not parse JSON fixture: ${json_file}" >&2
        exit "${scan_status}"
      fi
    fi
  done < <(find -P "${root}" -type f -name '*.json' -print0)
done

mapfile -d '' publishable_files < <(
  for root in "${publishable_roots[@]}"; do
    find -P "${root}" -type f -print0
  done
)
for publishable_file in "${publishable_files[@]}"; do
  if grep -n -i -a -E -- "${secret_pattern}" "${publishable_file}" ||
    grep -a -F -q "${cbor_secret_args[@]}" -- "${publishable_file}"; then
    echo "forbidden secret material found in public conformance fixtures" >&2
    exit 1
  else
    scan_status=$?
    if (( scan_status != 1 )); then
      echo "secret scan could not inspect all publishable conformance fixtures" >&2
      exit "${scan_status}"
    fi
  fi
done

mapfile -t profiles < <(find "${profile_root}" -type f -name profile.json -print | sort)
if (( ${#profiles[@]} != 7 )); then
  echo "expected exactly seven public profile manifests" >&2
  exit 1
fi
for profile in "${profiles[@]}"; do
  normative_requirements="$(jq -er '.normative_requirements' "${profile}")"
  [[ "${normative_requirements}" == profiles/*/normative-requirements.md &&
    -s "${fixture_root}/${normative_requirements}" ]] || {
    echo "missing declared profile normative requirements for ${profile}" >&2
    exit 1
  }
done

mapfile -t support < <(find "${fixture_root}/support" -type f -print | sort)
mapfile -t provider_files < <(find "${fixture_root}/providers" -type f -print | sort)
mapfile -t provider_schemas < <(
  for provider_manifest in "${provider_manifests[@]}"; do
    jq -r --arg root "${fixture_root}" '.schemas[] | "\($root)/\(.)"' "${provider_manifest}"
  done | sort -u
)
mapfile -t expected_provider_files < <(
  printf '%s\n' "${provider_manifests[@]}" "${provider_schemas[@]}" | sort
)
if [[ "${provider_files[*]}" != "${expected_provider_files[*]}" ]]; then
  echo "public provider artifact inventory has undeclared files" >&2
  exit 1
fi
expected_provider_schemas=$(( ${#provider_manifests[@]} * ${family_count} ))
if (( ${#provider_schemas[@]} != expected_provider_schemas )); then
  echo "each provider must own exactly ${family_count} family schemas" >&2
  exit 1
fi
if (( ${#provider_manifests[@]} < 7 )); then
  echo "expected at least one provider for each of the seven claim layers" >&2
  exit 1
fi
support_manifest="${fixture_root}/support/package-manifest.json"
jq -e '
  .magic == "SPM1" and .version == 1 and
  (.artifacts | type == "array" and length > 0) and
  ([.artifacts[].path] | unique | length) == (.artifacts | length) and
  all(.artifacts[];
    ((.path | test("^support/[A-Za-z0-9._/-]+$")) and
      ((.path | contains("..")) | not)) and
    (.media_type | test("^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")) and
    (.role | IN("normative-specification", "schema", "licence", "notice", "sbom",
      "provenance", "limitations", "fixture-contract-policy", "authority-declaration")) and
    (.provider_package | type == "boolean"))
' "${support_manifest}" >/dev/null || {
  echo "invalid support package manifest" >&2
  exit 1
}
mapfile -t expected_support < <(
  jq -r --arg root "${fixture_root}" '.artifacts[].path | "\($root)/\(.)"' "${support_manifest}" | sort
)
if [[ "${support[*]}" != "${expected_support[*]}" ]]; then
  echo "public support artifact inventory does not match the current CPF1 contract" >&2
  exit 1
fi

jq -e '
  .magic == "DFA1" and .version == 1 and .lifecycle == "Draft" and
  .authority_kind == "repository-test-fixture-only" and
  (.trust_policy_id | type == "string" and length > 0) and
  (.trust_policy_epoch | type == "number" and . > 0 and floor == .) and
  (.effective_timeline_position | type == "number" and . >= 0 and floor == .) and
  (.fixture_authority_key_id | type == "string" and length > 0) and
  (.fixture_authority_public_key_hex | test("^[0-9a-f]{64}$")) and
  (.trust_roots | length == 1) and
  .trust_roots[0].key_id == .fixture_authority_key_id and
  .trust_roots[0].root_version == 1 and .trust_roots[0].algorithm == "Ed25519" and
  .trust_roots[0].public_key_hex == .fixture_authority_public_key_hex and
  .revoked_key_ids == [] and .revoked_artifact_digests == [] and
  (.minimum_versions | length > 0) and
  all(.minimum_versions[]; (.artifact_kind | length > 0) and (.semantic_version | length > 0)) and
  .previous_trust_policy_snapshot_digest == null and
  (.execution_profiles | length == 2) and
  ([.execution_profiles[].profile_id] | sort == ["deterministic-air-gapped-v1", "deterministic-local-v1"]) and
  (.replay_execution_profiles | length == 1) and
  .replay_execution_profiles[0].profile_id == "replay-v1" and
  all(.execution_profiles[], .replay_execution_profiles[];
    .semantic_version == "1.0.0" and .network_allowed == false and
    .capability_ids == [] and
    (.architecture_rules | length > 0) and (.numeric_rules | length > 0) and
    (.scheduler_driver_order | length > 0) and (.tick_policy | length > 0) and
    (.schemas_and_upcasters | length > 0) and (.artifact_rules | length > 0) and
    (.deterministic_budgets | length == 8) and all(.deterministic_budgets[]; . > 0) and
    (.allowed_operational_differences | length <= 64) and
    .minimum_evaluator_version == "1.0.0" and .maximum_evaluator_version == "1.0.0" and
    .previous_profile_digest == null
  ) and
  all(.execution_profiles[];
    .reproducibility_classes == ["ProfileRecomputation", "CrossProfileConformance"]
  ) and
  .replay_execution_profiles[0].reproducibility_classes == ["RecordedReplay"]
' "${fixture_root}/support/draft-execution-authority.json" >/dev/null || {
  echo "invalid Draft execution-authority source" >&2
  exit 1
}

for path in "${inputs[@]}" "${expected[@]}" "${oracles[@]}" "${profiles[@]}" "${provider_files[@]}" "${support[@]}" ${auxiliary_files[@]+"${auxiliary_files[@]}"}; do
  [[ -s "${path}" ]] || {
    echo "empty conformance fixture: ${path}" >&2
    exit 1
  }
done

echo "verified ${#profiles[@]} public profiles, ${#inputs[@]} public inputs, ${#expected[@]} evidence-status records, ${#oracles[@]} oracle records, ${#provider_manifests[@]} provider manifests, ${#provider_schemas[@]} provider schemas, and ${#support[@]} support artifacts"
