#!/usr/bin/env bash
# Reuse the #444 evidence guest's kernel build (ADR-087 gate 5) across runs.
#
#   key ARCH         print the cache key: the signing key name and the kernel
#                    derivation's store hash
#   build ARCH       (main only) build every kernel output
#   export ARCH DIR  (main only) sign every built kernel output into a file
#                    binary cache in DIR, then verify DIR
#   verify ARCH DIR  require DIR to hold every output's closure, intact and
#                    signed by a key in trusted-public-keys
#   import ARCH DIR  copy every kernel output from DIR into the store
#   fetch ARCH DIR   download ARCH's published cache into DIR; print hit=true,
#                    or hit=false when nothing is published for this kernel
#   publish ARCH DIR (main only) publish DIR as a new release for ARCH's kernel
#   prune ARCH       (main only) delete ARCH's releases of the current kernel
#                    an hour after a newer one supersedes them, its releases for other kernel
#                    derivations once they are a week old, keeping the newest
#                    of them (so one stale release per architecture stays until
#                    a newer kernel replaces it), and its drafts once they are
#                    a day old; does nothing unless this run is main's tip
#   selftest DIR     (pull requests; needs jq, which the hosted Ubuntu runners
#                    ship) run the same signing, verifying and import
#                    code on a throwaway input-addressed path with a throwaway
#                    key. It proves the committed public key is trusted, not
#                    that the environment's secret matches it; export checks
#                    that on main.
#
# Every output the kernel derivation declares is cached (nixpkgs declares out,
# dev and modules); a missing output would make Nix rebuild the derivation.
#
# The guest kernel is rebuilt from source with the dev/test certificate, which
# took about 86 of the 105 minutes of every evidence run. Its derivation
# depends only on deploy/nixos and the pinned nixpkgs, so the same derivation
# hash names the same build.
#
# Storage: one release per kernel derivation (a prerelease, never "latest"),
# holding one asset named after the cache key. Release assets are not evicted;
# the Actions cache, always near its 10 GB limit, evicted the kernel within
# hours of saving it. Fetching needs only read access; only the main-only
# kernel cache job publishes. Where the files live is not part of the trust:
# every path must still carry the main-only signature. No release is changed
# after publication, so the repository may enable immutable releases: the asset
# is uploaded while the release is a draft, and old releases are deleted whole.
# An immutable release's tag name cannot be used again, even after deletion, so
# each tag is the cache key followed by the run id and attempt that published
# it. A kernel published twice is fetched from its newest release.
#
# Trust: the Nix daemon keeps require-sigs = true (scripts/install-pinned-nix.sh).
# export signs every path it writes with the secret key in
# QEMU_KERNEL_CACHE_SIGNING_KEY and refuses a key whose public half is not in
# the trusted-public-keys that /etc/nix/nix.conf gives both the client and the
# daemon; install-pinned-nix.sh trusts that public half. The secret belongs to
# the qemu-kernel-cache GitHub environment, whose deployment policy allows only
# main. That policy is a repository setting, which the workflow policy oracle
# cannot read. import never disables signature checks, so the daemon refuses an
# unsigned or foreign path. Only main publishes; pull requests fetch the
# asset named by the exact key. The key name is part of that key, so a
# rotated key never fetches entries signed by the old one.
# Needs bash 4.4 or later (inherit_errexit); the hosted Ubuntu runners ship 5.x.
set -euo pipefail
# A failure inside $(...) stops the script too, as it does outside.
shopt -s inherit_errexit

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
flake="${root}/deploy/nixos"
key_file=""
signing_key_name=piglor-qemu-kernel-1
# GitHub refuses release assets of 2 GiB or more.
asset_limit=$((2 * 1024 * 1024 * 1024))

usage() {
  printf 'usage: %s key ARCH | build ARCH | prune ARCH | export ARCH DIR | verify ARCH DIR | import ARCH DIR | fetch ARCH DIR | publish ARCH DIR | selftest DIR\n' "$0" >&2
  exit 2
}

require_architecture() {
  case "$1" in
  x86_64 | aarch64) ;;
  *) usage ;;
  esac
}

kernel_attribute() {
  printf '%s#nixosConfigurations.qemu-evidence-%s.config.boot.kernelPackages.kernel' "${flake}" "$1"
}

# The concrete path of every kernel output, evaluated against the local
# store. Passing them instead of flake installables keeps `nix copy` from
# evaluating the flake against the file binary cache, and keeps export from
# building anything.
kernel_paths() {
  nix eval --raw --no-update-lock-file "$(kernel_attribute "$1")" --apply \
    'kernel: builtins.concatStringsSep "\n" (map (output: (builtins.getAttr output kernel).outPath) kernel.outputs) + "\n"'
}

read_kernel_paths() {
  mapfile -t paths < <(kernel_paths "$1")
  local path
  if ((${#paths[@]} == 0)); then
    printf 'the kernel has no output paths\n' >&2
    exit 1
  fi
  for path in "${paths[@]}"; do
    if ! [[ ${path} =~ ^/nix/store/[0-9a-z]{32}-[^/]+$ ]]; then
      printf 'unexpected kernel output path: %s\n' "${path}" >&2
      exit 1
    fi
  done
}

cache_key() {
  local drv hash
  drv="$(nix eval --raw --no-update-lock-file "$(kernel_attribute "$1").drvPath")"
  hash="$(basename -- "${drv}")"
  hash="${hash%%-*}"
  if ! [[ ${hash} =~ ^[0-9a-z]{32}$ ]]; then
    printf 'unexpected kernel derivation path: %s\n' "${drv}" >&2
    exit 1
  fi
  printf 'qemu-kernel-%s-%s-%s\n' "${signing_key_name}" "$1" "${hash}"
}

key() {
  local name
  name="$(cache_key "$1")"
  printf 'key=%s\n' "${name}"
}

build() {
  local kernel
  kernel="$(kernel_attribute "$1")"
  nix build --no-update-lock-file --no-link --print-build-logs "${kernel}^*"
}

remove_key_file() {
  if [[ -n ${key_file} ]]; then
    rm -f -- "${key_file}"
  fi
}

trusted_public_keys() {
  nix config show trusted-public-keys
}

# in_list WORD LIST: LIST, whitespace-separated, contains WORD as a whole
# entry. read -d '' -a takes every line and splits without glob expansion;
# it returns 1 at the end of input, which is not an error here.
in_list() {
  local entry entries
  read -r -d '' -a entries <<<"$2" || true
  for entry in "${entries[@]}"; do
    if [[ ${entry} == "$1" ]]; then
      return 0
    fi
  done
  return 1
}

require_trusted() {
  if ! in_list "$1" "$(trusted_public_keys)"; then
    printf 'the signing key public half %s is not in trusted-public-keys\n' "$1" >&2
    exit 1
  fi
}

# sign_into SECRET DIR PATH...: write the closures of PATH... to the file
# binary cache DIR, each signed with SECRET held in a private temporary file.
sign_into() {
  local secret=$1 dir=$2
  shift 2
  trap remove_key_file EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
  key_file="$(umask 077 && mktemp)"
  printf '%s' "${secret}" >"${key_file}"
  # Compressed NARs keep each architecture's asset under GitHub's 2 GiB limit.
  nix copy --to "file://${dir}?compression=zstd&secret-key=${key_file}" "$@"
  remove_key_file
}

# verify_paths DIR PATH...: every path in the closures must be intact and
# signed by a key in trusted-public-keys, which is what the daemon checks.
verify_paths() {
  local dir=$1
  shift
  nix store verify --recursive --store "file://${dir}" --sigs-needed 1 "$@"
}

verify_cache() {
  read_kernel_paths "$1"
  verify_paths "$2" "${paths[@]}"
}

export_cache() {
  local secret public
  secret="${QEMU_KERNEL_CACHE_SIGNING_KEY:-}"
  # No child process inherits the secret; it reaches nix on stdin or as a
  # 0600 file.
  unset QEMU_KERNEL_CACHE_SIGNING_KEY
  if [[ -z ${secret} ]]; then
    printf 'QEMU_KERNEL_CACHE_SIGNING_KEY is not set\n' >&2
    exit 1
  fi
  public="$(printf '%s' "${secret}" | nix key convert-secret-to-public)"
  if [[ ${public} != "${signing_key_name}":* ]]; then
    printf 'the signing key is not named %s\n' "${signing_key_name}" >&2
    exit 1
  fi
  require_trusted "${public}"
  read_kernel_paths "$1"
  sign_into "${secret}" "$2" "${paths[@]}"
  verify_cache "$1" "$2"
}

# import_paths DIR PATH...: the daemon checks every signature.
import_paths() {
  local dir=$1
  shift
  nix copy --from "file://${dir}" "$@"
}

import_cache() {
  read_kernel_paths "$1"
  import_paths "$2" "${paths[@]}"
}

# Every kernel cache release of every architecture and key, newest first, one
# "TAG<TAB>STATE<TAB>TIME<TAB>ID<TAB>RUN<TAB>ATTEMPT" line each: a published
# release holding its fully uploaded asset, timed by its publication, or a draft,
# whose upload never finished, timed by its last change. The run id and attempt
# order releases of the same second. A release without a tag name, a positive
# integer id, a list of assets or a real timestamp gets no line, so no field is
# ever empty and the fields cannot shift.
kernel_releases() {
  gh api --paginate "repos/${GH_REPO}/releases?per_page=100" --jq '
    def timestamp: strings
      | select(test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\\z"))
      | select(. as $text | try (fromdateiso8601 | todateiso8601 == $text) catch false);
    .[]
    | (.tag_name | strings) as $tag
    | select($tag | test("\\Aqemu-kernel-.+-[0-9a-z]{32}[.][0-9]+[.][0-9]+\\z"))
    | ($tag | split(".")) as $parts
    | (.id | numbers | select(. > 0 and . == floor) | floor | tostring
        | select(test("\\A[1-9][0-9]*\\z"))) as $id
    | if .draft then
        ((.updated_at | timestamp) // (.created_at | timestamp)) as $time
        | [$tag, "draft", $time, $id, $parts[-2], $parts[-1]]
      else
        (.published_at | timestamp) as $time
        | (.assets | arrays)[]
        | objects
        | select(.state == "uploaded" and .name == ($parts[:-2] | join(".")) + ".tar")
        | [$tag, "published", $time, $id, $parts[-2], $parts[-1]]
      end
    | @tsv' |
    LC_ALL=C sort -t $'\t' -k3,3r -k5,5nr -k6,6nr
}

# The archive holds only the binary cache's regular files and directories,
# at relative paths.
require_cache_archive() {
  local entry verbose names
  verbose="$(tar -tvf "$1")"
  names="$(tar -tf "$1")"
  while IFS= read -r entry; do
    if [[ ${entry} != [-d]* ]]; then
      printf 'the kernel cache archive holds a non-regular entry: %s\n' "${entry}" >&2
      exit 1
    fi
  done <<<"${verbose}"
  while IFS= read -r entry; do
    if ! [[ ${entry} =~ ^(\./)?([A-Za-z0-9+_.-]+/)*[A-Za-z0-9+_.-]*$ ]] || [[ /${entry}/ == */../* ]]; then
      printf 'unexpected kernel cache archive entry: %s\n' "${entry}" >&2
      exit 1
    fi
  done <<<"${names}"
}

fetch_cache() {
  local name releases tag state rest newest="" downloads
  # The directory is emptied before unpacking, so refuse anything but a plain
  # absolute path at least two levels deep, even when nothing is fetched.
  if ! [[ $2 =~ ^(/[A-Za-z0-9._+-]+){2,}$ ]] || [[ /$2/ == */../* || /$2/ == */./* ]]; then
    printf 'the kernel cache directory %s must be a plain absolute path two levels deep\n' "$2" >&2
    exit 2
  fi
  name="$(cache_key "$1")"
  releases="$(kernel_releases)"
  while IFS=$'\t' read -r tag state rest; do
    # The tag without its run id and attempt is exactly the key.
    if [[ ${state} == published && ${tag%.*.*} == "${name}" ]]; then
      newest="${tag}"
      break
    fi
  done <<<"${releases}"
  name+=.tar
  if [[ -z ${newest} ]]; then
    printf 'no published kernel cache %s\n' "${name}" >&2
    printf 'hit=false\n'
    return 0
  fi
  downloads="$(mktemp -d)"
  # A download that fails is a miss: main then rebuilds and publishes a newer
  # release. An archive that downloads but is malformed, or fails the
  # signature check afterwards, is an error.
  if ! gh release download "${newest}" --pattern "${name}" --dir "${downloads}"; then
    rm -rf -- "${downloads}"
    printf 'the kernel cache %s could not be downloaded\n' "${name}" >&2
    printf 'hit=false\n'
    return 0
  fi
  require_cache_archive "${downloads}/${name}"
  rm -rf -- "$2"
  mkdir -p -- "$2"
  tar -xf "${downloads}/${name}" -C "$2" --no-same-owner --no-same-permissions
  rm -rf -- "${downloads}"
  printf 'hit=true\n'
}

publish_cache() {
  local name archive uploads size
  name="$(cache_key "$1").tar"
  uploads="$(mktemp -d)"
  archive="${uploads}/${name}"
  tar -cf "${archive}" -C "$2" .
  size="$(stat -c %s -- "${archive}")"
  printf 'kernel cache archive %s: %s bytes\n' "${name}" "${size}"
  if ((size >= asset_limit)); then
    printf 'the kernel cache archive %s is 2 GiB or larger\n' "${name}" >&2
    exit 1
  fi
  # With an asset, gh creates a draft, uploads and only then publishes, and it
  # deletes the draft when the upload fails.
  gh release create "${name%.tar}.${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT}" "${archive}" \
    --prerelease --latest=false \
    --title "QEMU evidence kernel cache ${name%.tar}" \
    --notes 'Signed Nix binary cache of the QEMU evidence guest kernel (scripts/qemu-kernel-cache.sh).'
  rm -rf -- "${uploads}"
}

# Runs on every main run, so a failed deletion is retried. Releases of every
# key name are pruned, including a rotated one. A run that is not main's tip
# prunes nothing, so a rerun of an older commit cannot delete the kernel that
# pull requests fetch. When a push that touches none of the workflow's paths
# lands after a kernel-touching one, the earlier run is no longer the tip and
# pruning waits for the next kernel-touching push.
#
# Of the current kernel the newest release stays, and each older one goes once
# the release that replaced it has been published for an hour: a fetch that
# listed before that may still be downloading it. A release of another kernel goes only when it is
# more than a week old and is not the newest of those; that guards a push
# landing between the tip check and the listing. A draft was never fetchable and
# goes after a day, longer than any publish.
prune() {
  local LC_ALL=C
  local current releases tag state created id rest cutoff draft_cutoff superseded_cutoff tip
  local newer="" superseded other_kept=false seen=" "
  # A rerun of an older main commit must not prune: the kernel pull requests
  # fetch belongs to main's tip.
  tip="$(gh api "repos/${GH_REPO}/commits/main" --jq .sha)"
  if [[ ${tip} != "${GITHUB_SHA}" ]]; then
    printf 'not pruning: %s is not main'"'"'s tip %s\n' "${GITHUB_SHA}" "${tip}"
    return 0
  fi
  current="$(cache_key "$1")"
  cutoff="$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)"
  draft_cutoff="$(date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%SZ)"
  superseded_cutoff="$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)"
  releases="$(kernel_releases)"
  while IFS=$'\t' read -r tag state created id rest; do
    # The architecture is the field right before the derivation hash.
    if ! [[ ${tag} =~ ^qemu-kernel-.+-$1-[0-9a-z]{32}[.][0-9]+[.][0-9]+$ ]]; then
      continue
    fi
    if [[ ${state} == draft ]]; then
      # By id: a draft's tag name need not be unique.
      if [[ ${created} < "${draft_cutoff}" ]]; then
        gh api -X DELETE "repos/${GH_REPO}/releases/${id}"
      fi
      continue
    fi
    # One decision a release: a second line would supersede it with itself.
    if [[ ${seen} == *" ${tag} "* ]]; then
      continue
    fi
    seen+="${tag} "
    if [[ ${tag%.*.*} == "${current}" ]]; then
      # Newest first, so the line before is the release that replaced this one.
      superseded="${newer}"
      newer="${created}"
      if [[ -z ${superseded} ]] || ! [[ ${superseded} < "${superseded_cutoff}" ]]; then
        continue
      fi
    elif [[ ${other_kept} == false ]]; then
      other_kept=true
      continue
    elif ! [[ ${created} < "${cutoff}" ]]; then
      continue
    fi
    gh release delete "${tag}" --cleanup-tag --yes
  done <<<"${releases}"
}

# A path the store did not build or substitute from a trusted cache: built
# locally from an input-addressed derivation with a unique name, so it has no
# signature. A content-addressed path (nix store add-file, builtins.toFile)
# needs no signature at all and would prove nothing.
selftest_sample() {
  local nonce path info
  nonce="$(date +%s%N)"
  path="$(nix build --impure --no-link --print-out-paths --expr "derivation {
    name = \"qemu-kernel-cache-selftest-${nonce}\";
    system = builtins.currentSystem;
    builder = \"/bin/sh\";
    args = [ \"-c\" \"echo ${nonce} > \$out\" ];
  }")"
  info="$(nix path-info --json --json-format 1 "${path}")"
  # --argjson rejects empty or malformed output, which jq -e would pass.
  if ! jq -e -n --argjson info "${info}" '$info | [.[]] | length == 1 and all(.ca == null)' >/dev/null; then
    printf 'the self-test sample %s is content-addressed or its path-info is unreadable\n' "${path}" >&2
    exit 1
  fi
  printf '%s\n' "${path}"
}

selftest() {
  local dir=$1 secret public path entry entries found=false refused trusted
  # Read once, so both trust checks below judge the same, non-empty list.
  trusted="$(trusted_public_keys)"
  read -r -d '' -a entries <<<"${trusted}" || true
  for entry in "${entries[@]}"; do
    if [[ ${entry} =~ ^${signing_key_name}:[A-Za-z0-9+/]{43}=$ ]]; then
      found=true
    fi
  done
  if [[ ${found} != true ]]; then
    printf 'trusted-public-keys has no %s key\n' "${signing_key_name}" >&2
    exit 1
  fi
  secret="$(nix key generate-secret --key-name qemu-kernel-cache-selftest)"
  public="$(printf '%s' "${secret}" | nix key convert-secret-to-public)"
  if in_list "${public}" "${trusted}"; then
    printf 'the throwaway key %s is unexpectedly trusted\n' "${public}" >&2
    exit 1
  fi
  path="$(selftest_sample)"
  sign_into "${secret}" "${dir}" "${path}"
  NIX_CONFIG="trusted-public-keys = ${public}" verify_paths "${dir}" "${path}"
  if refused="$(verify_paths "${dir}" "${path}" 2>&1)"; then
    printf 'a path signed by an untrusted key passed verification\n' >&2
    exit 1
  fi
  if [[ ${refused} != *untrusted* ]]; then
    printf 'verification failed for a reason other than trust:\n%s\n' "${refused}" >&2
    exit 1
  fi
  nix store delete "${path}"
  if refused="$(import_paths "${dir}" "${path}" 2>&1)"; then
    printf 'the daemon imported a path signed by an untrusted key\n' >&2
    exit 1
  fi
  if [[ ${refused} != *signature* ]]; then
    printf 'the import failed for a reason other than its signature:\n%s\n' "${refused}" >&2
    exit 1
  fi
  printf 'kernel cache self-test passed\n'
}

case "${1:-}" in
key | build | prune)
  (($# == 2)) || usage
  require_architecture "$2"
  "$1" "$2"
  ;;
export | verify | import | fetch | publish)
  (($# == 3)) || usage
  require_architecture "$2"
  "$1_cache" "$2" "$3"
  ;;
selftest)
  (($# == 2)) || usage
  selftest "$2"
  ;;
*) usage ;;
esac
