# NixOS packaging module for hosted Sandbox Provider execution of the
# community Plugin conformance adapter and its worker.
#
# Builds static ELF binaries for /adapter (pos-plugin-conformance-adapter),
# /pos-plugin-worker (pos-plugin-worker), and release-feature pos-sandboxd
# (no test-support), then packages the dual-binary signed EROFS + dm-verity
# DDI using deploy/nixos/dev-trust/root-hash-dev-test.{key,crt}.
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

  pluginAdapter = rustPlatform.buildRustPackage {
    pname = "pos-plugin-conformance-adapter";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-plugin-conformance-adapter"
      "--bin"
      "pos-plugin-conformance-adapter"
    ];
    env.RUSTFLAGS = staticRustFlags;
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-plugin-conformance-adapter";
  };

  pluginWorker = rustPlatform.buildRustPackage {
    pname = "pos-plugin-worker";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-plugin-worker"
      "--bin"
      "pos-plugin-worker"
    ];
    env.RUSTFLAGS = staticRustFlags;
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-plugin-worker";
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

  rootSelector = rustPlatform.buildRustPackage {
    pname = "pos-root-selector";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-root-selector"
      "--bin"
      "pos-root-selector"
    ];
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-root-selector";
  };

  evaluator = rustPlatform.buildRustPackage {
    pname = "pos-reference-evaluator";
    version = "0";
    src = source;
    cargoLock.lockFile = repository + "/Cargo.lock";
    cargoBuildFlags = [
      "--package"
      "pos-reference"
      "--bin"
      "pos-reference-evaluator"
    ];
    auditable = false;
    doCheck = false;
    meta.mainProgram = "pos-reference-evaluator";
  };

  pluginDdi =
    pkgs.runCommand "piglor-plugin-conformance-ddi"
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
        ADAPTER = "${pluginAdapter}/bin/pos-plugin-conformance-adapter";
        WORKER = "${pluginWorker}/bin/pos-plugin-worker";
      }
      ''
        bash ${./build-plugin-ddi.sh} ${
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
  tcgVm = pkgs.runCommand "piglor-plugin-conformance-vm-tcg" { } ''
    mkdir -p "$out/bin"
    cp ${config.system.build.vm}/bin/${runner} "$out/bin/${runner}"
    chmod u+w "$out/bin/${runner}"
    substituteInPlace "$out/bin/${runner}" \
      --replace-fail ${lib.escapeShellArg accelerator.from} ${lib.escapeShellArg accelerator.to}
  '';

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

  spi1 = pkgs.runCommand "piglor-plugin-conformance-spi1" { nativeBuildInputs = [ pkgs.xxd ]; } ''
    printf '%s' 828764535049310184440a5800001650fd7069676c6f72000000000000000000187782440a59fffc199c401a4000000085190fa019109a19119419128e191388781b72756e74696d652d6174746573746174696f6e2e6564323535313958207f86cb86496e0965d97e3ead459b5d67e6d01755b5936ba844d5e66240a15e54 \
      | xxd -r -p >"$out"
  '';

  fixtures = lib.fileset.toSource {
    root = repository + "/fixtures/conformance";
    fileset = repository + "/fixtures/conformance";
  };

  collector = pkgs.writeShellApplication {
    name = "piglor-plugin-conformance-collector";
    runtimeInputs = [
      config.systemd.package
      pkgs.binutils
      pkgs.coreutils
      pkgs.gnugrep
    ];
    runtimeEnv = {
      PIGLOR_PLUGIN_DDI = pluginDdi;
      PIGLOR_SANDBOXD = "${sandboxdRelease}/bin/pos-sandboxd";
      PIGLOR_ROOT_SELECTOR = "${rootSelector}/bin/pos-root-selector";
      PIGLOR_EVALUATOR = "${evaluator}/bin/pos-reference-evaluator";
      PIGLOR_CONFORMANCE_DRIVER = "${sandboxdConformance}/bin/pos-sandboxd-conformance";
      PIGLOR_SPI1 = spi1;
      PIGLOR_FIXTURES = fixtures;
    };
    text = builtins.readFile ./collect-plugin-evidence.sh;
  };
in
{
  imports = [ "${modulesPath}/virtualisation/qemu-vm.nix" ];

  piglor.mountfsdActivation = {
    enable = true;
    rootHashCertificate = ../dev-trust/root-hash-dev-test.crt;
  };

  system.build.piglorPluginConformanceAdapter = pluginAdapter;
  system.build.piglorPluginConformanceWorker = pluginWorker;
  system.build.piglorPluginConformanceDdi = pluginDdi;
  system.build.piglorPluginConformanceSandboxd = sandboxdRelease;
  system.build.piglorPluginConformanceRootSelector = rootSelector;
  system.build.piglorPluginConformanceEvaluator = evaluator;
  system.build.piglorPluginConformanceCollector = collector;
  system.build.piglorPluginConformanceVm = tcgVm;

  system.stateVersion = "26.05";
  boot.kernelModules = [
    "loop"
    "dm_verity"
    "erofs"
  ];
  environment.etc."sysctl.d/60-piglor-sandbox.conf".source = ../../sysctl.d/60-piglor-sandbox.conf;

  networking.hostName = "piglor-plugin-conformance";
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

  systemd.services.piglor-plugin-conformance = {
    description = "Verify hosted Plugin conformance DDI under QEMU TCG";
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
    };
  };
}
