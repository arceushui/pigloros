# NixOS packaging module for hosted Sandbox Provider Air-Gapped execution of
# all 12 ADR-059 non-interference rows x 4 variants.
{
  config,
  lib,
  pkgs,
  modulesPath,
  ...
}:
let
  repository = ../../..;
  rustToolchain = pkgs.rust_1_97.packages.prebuilt;
  rustPlatform = pkgs.makeRustPlatform { inherit (rustToolchain) rustc cargo; };
  source = lib.fileset.toSource {
    root = repository;
    fileset = lib.fileset.unions [
      (repository + "/Cargo.toml")
      (repository + "/Cargo.lock")
      (repository + "/apps")
      (repository + "/crates")
      (repository + "/plugins")
      (repository + "/fixtures/conformance")
    ];
  };

  staticRustFlags = "-C target-feature=+crt-static -C link-arg=-L${pkgs.glibc.static}/lib";

  niSubject = rustPlatform.buildRustPackage {
    pname = "pos-ni-air-gapped-subject";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-experiment"
      "--bin"
      "pos-ni-air-gapped-subject"
    ];
    buildFeatures = [ "test-support" ];
    env.RUSTFLAGS = staticRustFlags;
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-ni-air-gapped-subject";
  };

  niWorker = rustPlatform.buildRustPackage {
    pname = "pos-ni-g-ops-worker";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-experiment"
      "--bin"
      "pos-ni-g-ops-worker"
    ];
    buildFeatures = [ "test-support" ];
    env.RUSTFLAGS = staticRustFlags;
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-ni-g-ops-worker";
  };

  niDriver = rustPlatform.buildRustPackage {
    pname = "pos-ni-air-gapped-driver";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-experiment"
      "--bin"
      "pos-ni-air-gapped-driver"
    ];
    buildFeatures = [ "test-support" ];
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-ni-air-gapped-driver";
  };

  sandboxdRelease = rustPlatform.buildRustPackage {
    pname = "pos-sandboxd";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-sandboxd"
      "--bin"
      "pos-sandboxd"
    ];
    env.RUSTFLAGS = staticRustFlags;
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-sandboxd";
  };

  sandboxdConformance = rustPlatform.buildRustPackage {
    pname = "pos-sandboxd-conformance";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-sandboxd"
      "--bin"
      "pos-sandboxd-conformance"
    ];
    buildFeatures = [ "test-support" ];
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-sandboxd-conformance";
  };

  niDdi =
    pkgs.runCommand "piglor-non-interference-ddi"
      {
        nativeBuildInputs = [
          config.systemd.package
          pkgs.erofs-utils
          pkgs.jq
          pkgs.openssl
          pkgs.python3
        ];
        TRUSTED_KEY = ../dev-trust/root-hash-dev-test.key;
        TRUSTED_CERTIFICATE = ../dev-trust/root-hash-dev-test.crt;
        ADAPTER = "${niSubject}/bin/pos-ni-air-gapped-subject";
        WORKER = "${niWorker}/bin/pos-ni-g-ops-worker";
      }
      ''
        bash ${./build-ni-ddi.sh} ${
          if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "x86-64"
        } "$out"
      '';

  runner = "run-${config.system.name}-vm";
  accelerator =
    if pkgs.stdenv.hostPlatform.isAarch64 then
      {
        from = "-machine virt,gic-version=max,accel=kvm:tcg";
        to = "-machine virt,gic-version=max -accel tcg";
      }
    else
      {
        from = "-machine accel=kvm:tcg";
        to = "-accel tcg";
      };
  tcgVm = pkgs.runCommand "piglor-non-interference-vm-tcg" { } ''
    mkdir -p "$out/bin"
    cp ${config.system.build.vm}/bin/${runner} "$out/bin/${runner}"
    chmod u+w "$out/bin/${runner}"
    substituteInPlace "$out/bin/${runner}" \
      --replace-fail ${lib.escapeShellArg accelerator.from} ${lib.escapeShellArg accelerator.to}
  '';

  spi1 = pkgs.runCommand "piglor-non-interference-spi1" { nativeBuildInputs = [ pkgs.xxd ]; } ''
    printf '%s' 828764535049310184440a5800001650fd7069676c6f72000000000000000000187782440a59fffc199c401a4000000085190fa019109a19119419128e191388781b72756e74696d652d6174746573746174696f6e2e6564323535313958207f86cb86496e0965d97e3ead459b5d67e6d01755b5936ba844d5e66240a15e54 \
      | xxd -r -p >"$out"
  '';

  fixtures = lib.fileset.toSource {
    root = repository + "/fixtures/conformance";
    fileset = repository + "/fixtures/conformance/non-interference";
  };

  collector = pkgs.writeShellApplication {
    name = "piglor-collect-ni-evidence";
    runtimeInputs = [
      config.systemd.package
      pkgs.binutils-unwrapped
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      export PIGLOR_NI_DDI=${lib.escapeShellArg "${niDdi}"}
      export PIGLOR_SANDBOXD=${lib.escapeShellArg "${sandboxdRelease}/bin/pos-sandboxd"}
      export PIGLOR_CONFORMANCE_DRIVER=${lib.escapeShellArg "${sandboxdConformance}/bin/pos-sandboxd-conformance"}
      export PIGLOR_NI_DRIVER=${lib.escapeShellArg "${niDriver}/bin/pos-ni-air-gapped-driver"}
      export PIGLOR_SPI1=${lib.escapeShellArg "${spi1}"}
      export PIGLOR_FIXTURES=${lib.escapeShellArg "${fixtures}"}
      ${builtins.readFile ./collect-ni-evidence.sh}
    '';
  };
in
{
  imports = [ "${modulesPath}/virtualisation/qemu-vm.nix" ];

  piglor.mountfsdActivation = {
    enable = true;
    rootHashCertificate = ../dev-trust/root-hash-dev-test.crt;
  };

  system.build.piglorNonInterferenceVm = tcgVm;
  system.build.piglorNonInterferenceDdi = niDdi;
  system.build.piglorNonInterferenceCollector = collector;

  system.stateVersion = "26.05";
  boot.kernelModules = [
    "loop"
    "dm_verity"
    "erofs"
  ];
  environment.etc."sysctl.d/60-piglor-sandbox.conf".source = ../../sysctl.d/60-piglor-sandbox.conf;

  networking.hostName = "piglor-non-interference";
  networking.useDHCP = false;
  documentation.enable = false;

  virtualisation = {
    diskImage = null;
    memorySize = 2048;
    cores = 4;
    graphics = false;
    qemu.networkingOptions = lib.mkForce [ ];
    qemu.options = [
      "-nic none"
      "-no-reboot"
      "-qmp unix:qmp.sock,server=on,wait=off"
    ];
  };

  systemd.services.piglor-ni-evidence = {
    description = "Collect hosted Air-Gapped non-interference QEMU TCG evidence";
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-mountfsd.socket" ];
    unitConfig = {
      RequiresMountsFor = [ "/tmp/xchg" ];
      SuccessAction = "poweroff";
      FailureAction = "poweroff";
    };
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${lib.getExe collector} /tmp/xchg/guest";
      StandardOutput = "journal+console";
      StandardError = "journal+console";
      TimeoutStartSec = "30min";
    };
  };
}
