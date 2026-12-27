# Builds several programs of one evidence guest in one derivation with one
# shared Cargo target directory, so a crate that they share is compiled once.
#
# Each program still gets its own `cargo build`, with its own package, bins and
# features, so Cargo resolves features per program: never merge two programs
# into one command. One call is one RUSTFLAGS setting. Each program is returned
# under its own name and store path, holding only its own executables.
{
  lib,
  pkgs,
  rustPlatform,
  source,
  cargoLockFile,
}:
let
  # One derivation unpacks every locked crate. Upstream's importCargoLock makes
  # two derivations per crate, and starting those takes minutes on a CI runner.
  # Each crate is still fetched by its Cargo.lock checksum.
  lockPackages = lib.filter (package: package ? source) (fromTOML (builtins.readFile cargoLockFile)).package;
  crate =
    package:
    assert lib.assertMsg (package.source == "registry+https://github.com/rust-lang/crates.io-index")
      "${package.name}-${package.version} is not from crates.io: ${package.source}";
    {
      directory = "${package.name}-${package.version}";
      inherit (package) checksum;
      tarball = pkgs.fetchurl {
        name = "crate-${package.name}-${package.version}.tar.gz";
        url = "https://static.crates.io/crates/${package.name}/${package.version}/download";
        sha256 = package.checksum;
      };
    };
  # cargoSetupHook replaces the directory name cargo-vendor-dir with the real path.
  cargoDeps =
    pkgs.runCommand "cargo-vendor-dir"
      {
        crates = lib.concatMapStrings (
          package:
          let
            c = crate package;
          in
          "${c.directory} ${c.checksum} ${c.tarball}\n"
        ) lockPackages;
        passAsFile = [ "crates" ];
      }
      ''
        mkdir -p "$out/.cargo"
        cp "${cargoLockFile}" "$out/Cargo.lock"
        printf '%s\n' '[source.crates-io]' 'replace-with = "vendored-sources"' "" \
          '[source.vendored-sources]' 'directory = "cargo-vendor-dir"' >"$out/.cargo/config.toml"
        while read -r directory checksum tarball <&3; do
          mkdir "$out/$directory"
          tar xf "$tarball" -C "$out/$directory" --strip-components=1
          printf '{"files":{},"package":"%s"}' "$checksum" >"$out/$directory/.cargo-checksum.json"
        done 3<"$cratesPath"
      '';
in
{
  name,
  rustflags ? null,
  programs,
}:
let
  releaseDirectory = "target/${pkgs.stdenv.hostPlatform.rust.cargoShortTarget}/release";
  binsOf = program: program.bins or [ program.pname ];
  bins = lib.concatMap binsOf (lib.attrValues programs);

  cargoCommand = program: ''
    cargoBuildFlags=${
      lib.escapeShellArg (
        toString (
          [
            "--package"
            program.package
          ]
          ++ lib.concatMap (bin: [
            "--bin"
            bin
          ]) (binsOf program)
        )
      )
    }
    cargoBuildFeatures=${lib.escapeShellArg (toString (program.features or [ ]))}
    cargoBuildHook
  '';

  shared =
    assert lib.assertMsg (lib.allUnique bins) "${name}: two programs build the same executable";
    rustPlatform.buildRustPackage (
      {
        pname = name;
        version = "0";
        src = source;
        inherit cargoDeps;
        auditable = false;
        doCheck = false;
        buildPhase = lib.concatMapStrings cargoCommand (lib.attrValues programs);
        dontCargoInstall = true;
        installPhase = ''
          mkdir -p "$out/bin"
          cp -t "$out/bin" ${lib.concatMapStringsSep " " (bin: "${releaseDirectory}/${bin}") bins}
        '';
      }
      // lib.optionalAttrs (rustflags != null) { env.RUSTFLAGS = rustflags; }
    );
in
lib.mapAttrs (
  _: program:
  pkgs.runCommand "${program.pname}-0"
    { meta = lib.optionalAttrs (lib.elem program.pname (binsOf program)) { mainProgram = program.pname; }; }
    ''
      mkdir -p "$out/bin"
      cp -t "$out/bin" ${lib.concatMapStringsSep " " (bin: "${shared}/bin/${bin}") (binsOf program)}
    ''
) programs
