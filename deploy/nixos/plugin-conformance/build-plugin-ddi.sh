#!/usr/bin/env bash
# Builds the dual-binary signed EROFS + dm-verity DDI for the community Plugin
# conformance adapter (/adapter) and its worker (/pos-plugin-worker).
#
#   build-plugin-ddi.sh REPART_ARCHITECTURE OUT
#
# Environment:
#   ADAPTER              Path to static pos-plugin-conformance-adapter ELF.
#   WORKER               Path to static pos-plugin-worker ELF.
#   TRUSTED_KEY          PEM private key matching the guest evidence kernel cert.
#   TRUSTED_CERTIFICATE  PEM certificate trusted by the guest evidence kernel.
set -euo pipefail

architecture="$1"
out="$2"
mkdir -p "${out}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

mkdir -p "${work}/tree/usr/lib" "${work}/repart.d"
printf 'ID=pigloros-plugin-conformance\nVERSION_ID=1\n' >"${work}/tree/usr/lib/os-release"

validate_static_elf() {
  local binary_path="$1"
  python3 -I -c '
import struct
import sys

arch = sys.argv[1]
path = sys.argv[2]
machines = {"x86-64": 62, "arm64": 183}
if arch not in machines:
    raise SystemExit(f"unsupported architecture: {arch}")
machine = machines[arch]
with open(path, "rb") as handle:
    data = handle.read()
if len(data) < 100_000 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 or data[6] != 1:
    raise SystemExit(f"{path} is not a 64-bit little-endian ELF executable")
kind, found, version = struct.unpack_from("<HHI", data, 16)
if kind not in (2, 3) or found != machine or version != 1:
    raise SystemExit(f"{path} is not an executable for {arch}")
(offset,) = struct.unpack_from("<Q", data, 32)
size, count = struct.unpack_from("<HH", data, 54)
if size < 56 or offset + size * count > len(data):
    raise SystemExit(f"{path} has a malformed program header table")
segments = [
    struct.unpack_from("<IIQQQQQQ", data, offset + index * size)
    for index in range(count)
]
loads = [segment for segment in segments if segment[0] == 1]
if not loads:
    raise SystemExit(f"{path} has no loadable segment")
if any(segment[0] == 3 for segment in segments):
    raise SystemExit(f"{path} is dynamically linked")
if any(segment[2] + segment[5] > len(data) for segment in loads):
    raise SystemExit(f"{path} is truncated: a loadable segment reaches beyond the file")
if any(segment[5] > segment[6] for segment in loads):
    raise SystemExit(f"{path} has a loadable segment whose file size exceeds its memory size")
(entry,) = struct.unpack_from("<Q", data, 24)
if not any(segment[1] & 1 and segment[3] <= entry < segment[3] + segment[6] for segment in loads):
    raise SystemExit(f"{path}: the entry point is in no executable loadable segment")
' "${architecture}" "${binary_path}"
}

validate_static_elf "${ADAPTER}"
validate_static_elf "${WORKER}"

cp -- "${ADAPTER}" "${out}/adapter"
chmod 0755 "${out}/adapter"
cp -- "${WORKER}" "${out}/pos-plugin-worker"
chmod 0755 "${out}/pos-plugin-worker"

# Both static ELFs reside side-by-side in the EROFS root so current_exe().parent()
# resolves /pos-plugin-worker under the same dm-verity root hash.
cp -- "${ADAPTER}" "${work}/tree/adapter"
chmod 0755 "${work}/tree/adapter"
cp -- "${WORKER}" "${work}/tree/pos-plugin-worker"
chmod 0755 "${work}/tree/pos-plugin-worker"

# Empty mount points required inside the read-only EROFS root by systemd hardening
# and the release-launcher bind mount.
mkdir -p "${work}/tree/dev" "${work}/tree/proc" "${work}/tree/sys" "${work}/tree/run" \
  "${work}/tree/tmp" "${work}/tree/var/tmp" "${work}/tree/work" "${work}/tree/home" \
  "${work}/tree/root" "${work}/tree/.pigloros"
: >"${work}/tree/.pigloros/release-launcher"
chmod 0444 "${work}/tree/.pigloros/release-launcher"

cat >"${work}/repart.d/10-root.conf" <<'EOF'
[Partition]
Type=root
Format=erofs
CopyFiles=/
AddValidateFS=no
Verity=data
VerityMatchKey=root
VerityDataBlockSizeBytes=4096
VerityHashBlockSizeBytes=4096
Minimize=best
EOF

cat >"${work}/repart.d/11-root-verity.conf" <<'EOF'
[Partition]
Type=root-verity
Verity=hash
VerityMatchKey=root
VerityDataBlockSizeBytes=4096
VerityHashBlockSizeBytes=4096
Minimize=best
EOF

cat >"${work}/repart.d/12-root-verity-sig.conf" <<'EOF'
[Partition]
Type=root-verity-sig
Verity=signature
VerityMatchKey=root
EOF

seed=7c4a9e12-3b8f-4c21-9d60-5a2e8b1f4093
export SOURCE_DATE_EPOCH=0

systemd-repart --offline=yes --architecture="${architecture}" --seed="${seed}" \
  --definitions="${work}/repart.d" \
  --defer-partitions=root-verity-sig \
  --copy-source="${work}/tree" \
  --empty=create --size=auto --dry-run=no \
  --json=short \
  "${work}/unsigned.raw" >"${work}/plan.json"

jq --join-output '
  [.[] | .roothash? | select(type == "string" and test("^[0-9a-f]{64}$"))]
  | unique
  | if length == 1 then .[0] else error("expected exactly one root hash") end
' "${work}/plan.json" >"${out}/root-hash.txt"
test "$(wc -c <"${out}/root-hash.txt")" -eq 64
root_hash="$(cat "${out}/root-hash.txt")"

openssl smime -sign -in "${out}/root-hash.txt" \
  -inkey "${TRUSTED_KEY}" -signer "${TRUSTED_CERTIFICATE}" \
  -md sha256 -noattr -binary -outform der -out "${work}/plugin-conformance.p7s"
cp -- "${work}/unsigned.raw" "${out}/plugin-conformance.raw"
systemd-repart --offline=yes --architecture="${architecture}" --seed="${seed}" \
  --definitions="${work}/repart.d" \
  --dry-run=no \
  --join-signature="${root_hash}:${work}/plugin-conformance.p7s" \
  --certificate="${TRUSTED_CERTIFICATE}" \
  --json=short \
  "${out}/plugin-conformance.raw" >/dev/null
openssl x509 -in "${TRUSTED_CERTIFICATE}" -outform DER -out "${out}/plugin-conformance.der"
printf '%s: %s' \
  "$(openssl x509 -in "${TRUSTED_CERTIFICATE}" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p')" \
  "$(openssl x509 -in "${TRUSTED_CERTIFICATE}" -noout -ext subjectKeyIdentifier | tail -n 1 | tr -d ' :' | tr 'A-F' 'a-f')" \
  >"${out}/plugin-conformance.description"
