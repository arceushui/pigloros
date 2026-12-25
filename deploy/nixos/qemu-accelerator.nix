# The generated run-*-vm runner with an explicit accelerator instead of QEMU's
# `kvm:tcg` fallback list. An x86_64 runner takes it from PIGLOR_QEMU_ACCEL and
# refuses every value but `tcg` and `kvm`; an aarch64 runner is TCG only.
{ lib, pkgs }:
{
  name,
  vm,
  runner,
}:
let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  accelerator =
    if isAarch64 then
      {
        from = "-machine virt,gic-version=max,accel=kvm:tcg";
        to = "-machine virt,gic-version=max -accel tcg";
      }
    else
      {
        from = "-machine accel=kvm:tcg";
        to = ''-accel "$PIGLOR_QEMU_ACCEL"'';
      };
  guard = pkgs.writeText "piglor-qemu-accelerator-guard" ''
    case "''${PIGLOR_QEMU_ACCEL-}" in
    tcg | kvm) ;;
    *)
      echo 'PIGLOR_QEMU_ACCEL must be tcg or kvm' >&2
      exit 1
      ;;
    esac
  '';
in
pkgs.runCommand name { } ''
  mkdir -p "$out/bin"
  cp ${vm}/bin/${runner} "$out/bin/${runner}"
  chmod u+w "$out/bin/${runner}"
  substituteInPlace "$out/bin/${runner}" \
    --replace-fail ${lib.escapeShellArg accelerator.from} ${lib.escapeShellArg accelerator.to}
  ${lib.optionalString (!isAarch64) ''sed -i '1r ${guard}' "$out/bin/${runner}"''}
''
