#!/usr/bin/env bash
# Install one Cargo tool from a release archive whose URL and SHA-256 are fixed
# here. CONTRIBUTING.md says how to update a pin.
# Usage: install-pinned-tool.sh cargo-modules|cargo-depgraph|cargo-fuzz
set -euo pipefail

# install_archive NAME URL SHA256: check the archive's digest, then take only
# the member NAME from it into Cargo's bin directory.
install_archive() {
  local name=$1 url=$2 sha256=$3 bin
  bin="${CARGO_HOME:-${HOME}/.cargo}/bin"
  # Global, so that the exit trap still sees it.
  work="$(mktemp -d)"
  trap 'rm -rf -- "${work}"' EXIT
  curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error \
    --retry 3 --retry-all-errors --max-time 120 --output "${work}/archive" "${url}"
  printf '%s  %s\n' "${sha256}" "${work}/archive" | sha256sum --check --strict
  # To stdout, so no path or link stored in the archive is ever created.
  tar --extract --gzip --to-stdout --file "${work}/archive" -- "${name}" >"${work}/${name}"
  if [[ ! -s ${work}/${name} ]]; then
    printf '%s holds no program named %s\n' "${url}" "${name}" >&2
    return 1
  fi
  mkdir -p -- "${bin}"
  install -m 0755 -- "${work}/${name}" "${bin}/${name}"
  printf 'installed %s from %s\n' "${name}" "${url}"
}

# Sourced by the tests of install_archive.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
  return 0
fi

tool=${1-}
case "${tool}" in
  cargo-modules)
    url=https://github.com/cargo-bins/cargo-quickinstall/releases/download/cargo-modules-0.28.0/cargo-modules-0.28.0-x86_64-unknown-linux-gnu.tar.gz
    sha256=83f38df56544ade7b4f106fd2013e66b766367d61f56de16b8404b00c33fcbda
    ;;
  cargo-depgraph)
    url=https://github.com/cargo-bins/cargo-quickinstall/releases/download/cargo-depgraph-1.6.0/cargo-depgraph-1.6.0-x86_64-unknown-linux-gnu.tar.gz
    sha256=f53fa234150d7c964ef43ffbe6e9728eee65bfa219f2704a7bb706e733a8d467
    ;;
  cargo-fuzz)
    url=https://github.com/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz
    sha256=b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c
    ;;
  *)
    printf 'no pin for tool %q\n' "${tool}" >&2
    exit 1
    ;;
esac
install_archive "${tool}" "${url}" "${sha256}"
