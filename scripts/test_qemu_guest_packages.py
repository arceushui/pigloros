#!/usr/bin/env python3
"""Each QEMU guest lane triggers on exactly the workspace inputs its guest builds.

The package set comes from the ``programs`` of the lane's ``guest.nix`` and the
workspace manifests: every program is one ``cargo build`` with its own package
and features, so features resolve per program (resolver 2, no dev-dependencies,
build dependencies resolved on their own). To it come the files outside those
packages that their build scripts and sources read at compile time. A lane's
paths under ``WORKSPACE_DIRS`` must equal that set, one ``directory/**`` per
package or directory and one entry per other file.
"""

from __future__ import annotations

import pathlib
import posixpath
import re
import tempfile
import unittest

import affected_packages as workspace
import test_qemu_guest_sources as guest_sources

ROOT = pathlib.Path(__file__).resolve().parent.parent
LANES = ("non-interference", "plugin-conformance")
ARCHITECTURES = ("x86_64", "aarch64")
WORKSPACE_DIRS = ("apps/", "contracts/", "crates/", "fixtures/", "plugins/")

PROGRAM = re.compile(r'^ *package = "([^"]+)";\n(?: *bins = \[[^\]]*\];\n)?'
                     r"(?: *features = \[([^\]]*)\];\n)?( *\};)?", re.MULTILINE)
# Anything that would make the guest build something PROGRAM does not describe.
OTHER_BUILDS = re.compile(r"buildRustPackage|buildPackage|cargoBuild|craneLib")
FEATURE_SWITCHES = re.compile(r"(?i)no-?default-?features|all-?features")
CFG = re.compile(r"cfg\((.*)\)\Z")

TEST_ONLY = re.compile(r"#!?\[cfg\((?:test\)|all\(test\b)")
MODULE = re.compile(r"(?:pub(?:\([^)]*\))? )?mod (\w+);")
PATH_ATTRIBUTE = re.compile(r'#\[path = "([^"]+)"\]')
# Comments and literals are matched so that only code is left for ``code``: every
# ``include*!`` and every attribute that may name a path.
CODE = re.compile(r"""//[^\n]*|/\*.*?\*/|(?<!\w)b?r(\#*)".*?"\1|"(?:[^"\\]|\\.)*"|'(?:[^'\\\n]|\\[^'\n]+)'
                  |(?P<code>\binclude(?:_str|_bytes)?!\s*[(\[{]|\#!?\[\s*(?:path|cfg_attr)\b)""",
                  re.DOTALL | re.VERBOSE)
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
PLAIN = re.compile(r'"([^"\\]*)"')
CONDITIONAL_PATH = re.compile(r"#!?\[\s*cfg_attr\b[^\]]*\bpath\s*=")
# A build script stepping upwards one component at a time.
PARENT_STEP = re.compile(r'\b(?:join|push|new|from)\(\s*r?#*"(?:[^"\n]*/)?\.\."')
PARENT_LITERAL = re.compile(r'"((?:[^"\\\n]*/)?\.\./[^"\\\n]*)"')


def programs(guest: str) -> list[tuple[str, list[str]]]:
    """Return the package and features of every Rust program the guest builds."""
    code = re.sub(r"(?m)^\s*#.*$", "", guest)
    found = PROGRAM.findall(code)
    if not found or len(found) != len(re.findall(r"\bpackage = ", code)):
        raise AssertionError("a guest program is not in the understood shape")
    if OTHER_BUILDS.search(code) or any(not end for _, _, end in found):
        raise AssertionError("the guest builds Rust in a way this test does not understand")
    return [(package, re.findall(r'"([^"]+)"', features)) for package, features, _ in found]


def split_arguments(text: str) -> list[str]:
    arguments, depth, start = [], 0, 0
    for index, character in enumerate(text):
        depth += {"(": 1, ")": -1}.get(character, 0)
        if character == "," and depth == 0:
            arguments.append(text[start:index])
            start = index + 1
    return [argument.strip() for argument in [*arguments, text[start:]] if argument.strip()]


def holds(predicate: str, architecture: str) -> bool:
    """Whether a target predicate holds for a Linux guest of ``architecture``."""
    call = re.fullmatch(r"(all|any|not)\((.*)\)", predicate.strip(), re.DOTALL)
    if call:
        values = [holds(argument, architecture) for argument in split_arguments(call.group(2))]
        return {"all": all(values), "any": any(values), "not": not all(values)}[call.group(1)]
    known = {
        "unix": True,
        "windows": False,
        'target_os = "linux"': True,
        'target_os = "windows"': False,
        'target_os = "macos"': False,
        'target_arch = "wasm32"': False,
        'target_arch = "x86_64"': architecture == "x86_64",
        'target_arch = "aarch64"': architecture == "aarch64",
    }
    if predicate.strip() not in known:
        raise AssertionError(f"unknown target predicate: {predicate}")
    return known[predicate.strip()]


def argument(text: str, start: int) -> str:
    """Return the text from ``start`` up to the parenthesis that closes it."""
    depth, index = 1, start
    while index < len(text):
        literal = STRING.match(text, index)
        if literal:
            index = literal.end()
            continue
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if not depth:
            break
        index += 1
    return text[start:index].strip().removesuffix(",").strip()


def included(text: str, name: str, package: str) -> list[tuple[str, bool]]:
    """Return each compile-time read as ``(workspace path, compiled as Rust)``."""
    here = posixpath.dirname(name)
    reads = []
    for found in CODE.finditer(text):
        token, position = found.group("code"), found.start()
        if token is None:
            continue
        if token.startswith("#"):
            if token.endswith("path"):
                attribute = PATH_ATTRIBUTE.match(text, position)
                if attribute is None:
                    raise AssertionError(f"{name}: this path attribute is not understood")
                reads.append((posixpath.normpath(f"{here}/{attribute.group(1)}"), True))
            elif CONDITIONAL_PATH.match(text, position):
                raise AssertionError(f"{name}: a conditional path attribute is not understood")
            continue
        macro = token.split("!")[0]
        value = argument(text, found.end())
        refusal = AssertionError(f"{name}: {macro}! of {value!r} is not understood")
        if not token.endswith("("):
            raise refusal
        base, rest = here, [value]
        if value.startswith("concat!(") and value.endswith(")"):
            rest = split_arguments(value[len("concat!("):-1])
            if rest and rest[0] == 'env!("OUT_DIR")':
                continue
            if rest and rest[0] == 'env!("CARGO_MANIFEST_DIR")':
                base, rest = package, rest[1:]
        literal = PLAIN.fullmatch(rest[0]) if rest else None
        if literal is None:
            raise refusal
        # Further pieces may only name something below the directory the first one ends in,
        # and only inside the package.
        if rest[1:] and not (literal.group(1).endswith("/") and all(
                re.fullmatch(r'\$\w+|"(?:(?!\.\.)[^"\\])*"', piece) for piece in rest[1:])):
            raise refusal
        target = literal.group(1).lstrip("/") if base == package else literal.group(1)
        target = posixpath.normpath(f"{base}/{target}")
        if rest[1:] and not workspace.is_within(target, package):
            raise refusal
        reads.append((target, macro == "include"))
    return reads


class Workspace:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        manifest = workspace.load_toml(root / "Cargo.toml")["workspace"]
        self.inherited = manifest.get("dependencies", {})
        self.manifests = {
            path: workspace.load_toml(root / path / "Cargo.toml")
            for path in workspace.member_paths(root, manifest)
        }
        self.paths = {m["package"]["name"]: path for path, m in self.manifests.items()}
        overrides = workspace.load_toml(root / "Cargo.toml")
        for table in ("patch", "replace"):
            if re.search(r"'path':", repr(overrides.get(table, {}))):
                raise AssertionError(f"[{table}] with a path is not understood")

    def dependencies(self, path: str, table: str, architecture: str):
        """Yield ``(key, member path, optional, features)`` for each path dependency."""
        manifest = self.manifests[path]
        tables = [manifest.get(table, {})]
        for target, content in manifest.get("target", {}).items():
            predicate = CFG.match(target)
            if predicate is None:
                raise AssertionError(f"{path}: unknown target table {target}")
            if holds(predicate.group(1), architecture):
                tables.append(content.get(table, {}))
        for entries in tables:
            for key, spec in entries.items():
                shared = {}
                if isinstance(spec, dict) and spec.get("workspace"):
                    shared = self.inherited[key]
                target = workspace.dependency_path(path, key, spec, self.inherited)
                if target not in self.manifests:
                    if isinstance(spec, dict) and ("path" in spec or "path" in shared):
                        raise AssertionError(f"{path}: {key} is a path outside the members")
                    continue
                features = [*shared.get("features", []), *spec.get("features", [])]
                if shared.get("default-features", spec.get("default-features", True)):
                    features.append("default")
                yield key, target, spec.get("optional", False), features

    def linked(self, package: str, features: list[str], architecture: str) -> set[str]:
        """Return the members that ``cargo build --package`` compiles."""
        # A node is a member built for the target or for the build host.
        enabled: dict[tuple[str, bool], set[str]] = {}
        pending = [((self.paths[package], False), {"default", *features})]
        while pending:
            node, added = pending.pop()
            if node in enabled and added <= enabled[node]:
                continue
            enabled.setdefault(node, set()).update(added)
            pending.extend(self.expand(node, enabled[node], architecture))
        return {path for path, _ in enabled}

    def expand(self, node: tuple[str, bool], features: set[str], architecture: str):
        path, host = node
        table = self.manifests[path].get("features", {})
        activated: set[str] = set()
        forwarded: list[tuple[str, str, bool]] = []
        queue, seen = list(features), set()
        while queue:
            value = queue.pop()
            if value in seen:
                continue
            seen.add(value)
            if value.startswith("dep:"):
                activated.add(value[4:])
            elif "/" in value:
                key, feature = value.split("/", 1)
                forwarded.append((key.removesuffix("?"), feature, key.endswith("?")))
            elif value in table:
                queue.extend(table[value])
            else:
                activated.add(value)
        activated.update(key for key, _, weak in forwarded if not weak)
        for name, build in (("dependencies", host), ("build-dependencies", True)):
            for key, target, optional, wanted in self.dependencies(path, name, architecture):
                if optional and key not in activated:
                    continue
                extra = {feature for named, feature, _ in forwarded if named == key}
                yield (target, build), {*wanted, *extra}


def production_lines(text: str) -> tuple[str, list[tuple[str, str | None]]]:
    """Drop ``#[cfg(test)]`` items; also return the modules they declared.

    This relies on rustfmt: a block closes with a brace at the item's own
    indentation, and any other item ends there or left of it.
    """
    kept: list[str] = []
    dropped: list[tuple[str, str | None]] = []
    lines = iter(text.splitlines())
    for line in lines:
        if not TEST_ONLY.match(line.strip()):
            kept.append(line)
            continue
        if line.strip().startswith("#!"):
            return "", dropped
        indent = len(line) - len(line.lstrip())
        explicit = None
        item = next(lines, "")
        while item.strip().startswith(("#", "//")) or not item.strip():
            attribute = PATH_ATTRIBUTE.match(item.strip())
            explicit = attribute.group(1) if attribute else explicit
            item = next(lines, "")
        module = MODULE.match(item.strip())
        if module:
            dropped.append((module.group(1), explicit))
        closing = (" " * indent + "}", " " * indent + "};")
        end, block = item.rstrip(), False
        while True:
            outer = len(end) - len(end.lstrip()) <= indent
            block = block or (outer and end.endswith("{"))
            if end in closing if block else outer and end.endswith((";", "}", ",")):
                break
            following = next(lines, None)
            if following is None:
                break
            end = following.rstrip()
    return "\n".join(kept), dropped


def build_sources(root: pathlib.Path, package: str) -> dict[str, str]:
    """Return the production text of every Rust file of a package's build."""
    texts: dict[str, str] = {}
    excluded: list[str] = []
    manifest = workspace.load_toml(root / package / "Cargo.toml")
    build = manifest.get("package", {}).get("build", "build.rs")
    if isinstance(build, str) and posixpath.normpath(build) != "build.rs":
        raise AssertionError(f"{package}: a custom build script path is not scanned")
    library = posixpath.normpath(manifest.get("lib", {}).get("path", "src/lib.rs"))
    if not library.startswith("src/"):
        raise AssertionError(f"{package}: a library outside src/ is not scanned")
    # Programs may live outside src/; their directory is part of the build.
    directories = {"src"} | {
        posixpath.dirname(posixpath.normpath(program["path"]))
        for program in manifest.get("bin", []) if "path" in program
    }
    files = sorted({
        source for directory in directories
        if directory.split("/")[0] not in workspace.TEST_ONLY_DIRECTORIES
        for source in (root / package / directory).rglob("*.rs")
    }) + [root / package / "build.rs"]
    for source in files:
        if not source.is_file():
            continue
        name = source.relative_to(root).as_posix()
        texts[name], dropped = production_lines(source.read_text(encoding="utf-8"))
        directory, stem = posixpath.split(name.removesuffix(".rs"))
        if stem not in ("lib", "main", "mod"):
            directory = f"{directory}/{stem}"
        for module, explicit in dropped:
            if explicit:
                excluded.append(posixpath.normpath(f"{posixpath.dirname(name)}/{explicit}"))
            else:
                excluded += [f"{directory}/{module}.rs", f"{directory}/{module}"]
    return {
        name: text for name, text in texts.items()
        if not any(workspace.is_within(name, path) for path in excluded)
    }


def outside_reads(root: pathlib.Path, package: str) -> set[str]:
    """Return what a package's build reads outside its own directory."""
    found: set[str] = set()
    pending = list(build_sources(root, package).items())
    scanned = {name for name, _ in pending}
    while pending:
        name, text = pending.pop()
        reads = included(text, name, package)
        if name == f"{package}/build.rs":
            if PARENT_STEP.search(text):
                raise AssertionError(f"{name}: a path built from '..' steps is not understood")
            reads += [(posixpath.normpath(f"{package}/{literal}"), False)
                      for literal in PARENT_LITERAL.findall(text)]
        for target, compiled in reads:
            if workspace.is_within(target, package):
                continue
            if target.startswith("../") or not (root / target).exists():
                raise AssertionError(f"{name} reads {target}, which is not in the repository")
            found.add(target)
            if compiled and target.endswith(".rs") and target not in scanned:
                scanned.add(target)
                source = (root / target).read_text(encoding="utf-8")
                pending.append((target, production_lines(source)[0]))
    return found


def guest_inputs(root: pathlib.Path, guest: str) -> set[str]:
    """Return the trigger patterns a lane needs for the workspace inputs of ``guest``."""
    members = Workspace(root)
    packages: set[str] = set()
    for package, features in programs((root / guest).read_text(encoding="utf-8")):
        for architecture in ARCHITECTURES:
            packages |= members.linked(package, features, architecture)
    reads = set().union(*(outside_reads(root, package) for package in packages))
    directories = packages | {path for path in reads if (root / path).is_dir()}
    files = {
        path for path in reads - directories
        if not any(workspace.is_within(path, directory) for directory in directories)
    }
    return {f"{directory}/**" for directory in directories
            if not any(other != directory and workspace.is_within(directory, other)
                       for other in directories)} | files


def differences(patterns: list[str], needed: set[str]) -> tuple[set[str], set[str]]:
    """Return the missing and the surplus workspace patterns of a lane."""
    if any(pattern.startswith("!") for pattern in patterns):
        raise AssertionError("a lane may not exclude paths")
    listed = {pattern for pattern in patterns if pattern.startswith(WORKSPACE_DIRS)}
    return needed - listed, listed - needed


class QemuGuestPackageTests(unittest.TestCase):
    def test_each_lane_triggers_on_exactly_the_guest_workspace_inputs(self) -> None:
        for lane in LANES:
            with self.subTest(lane=lane):
                text = (ROOT / f".github/workflows/{lane}-qemu.yml").read_text(encoding="utf-8")
                needed = guest_inputs(ROOT, f"deploy/nixos/{lane}/guest.nix")
                patterns = guest_sources.pull_request_paths(text)
                self.assertEqual(differences(patterns, needed), (set(), set()))
                rust_programs = ROOT / "deploy/nixos/rust-programs.nix"
                self.assertIsNone(FEATURE_SWITCHES.search(rust_programs.read_text(encoding="utf-8")))


GUEST = """\
    programs = {
      subject = {
        pname = "subject";
        package = "app";
        bins = [ "subject" ];
%s      };
    };
"""


class FixtureWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.write("Cargo.toml", '[workspace]\nmembers = ["apps/app", "crates/*"]\n')
        self.package("apps/app", "app", """\
[features]
extra = ["dep:optional", "core/loud"]
[dependencies]
core = { path = "../../crates/core" }
optional = { path = "../../crates/optional", optional = true }
[dev-dependencies]
dev = { path = "../../crates/dev" }
[target.'cfg(windows)'.dependencies]
windows = { path = "../../crates/windows" }
[target.'cfg(all(unix, target_arch = "aarch64"))'.dependencies]
arm = { path = "../../crates/arm" }
""")
        self.package("crates/core", "core", """\
[features]
loud = ["dep:loud"]
[dependencies]
loud = { path = "../loud", optional = true }
[build-dependencies]
build = { path = "../build" }
""")
        for name in ("optional", "dev", "windows", "arm", "loud", "build", "later"):
            self.package(f"crates/{name}", name, "")
        self.write("deploy/guest.nix", GUEST % "")
        self.lane = ["apps/app/**", "crates/arm/**", "crates/build/**", "crates/core/**"]

    def write(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def package(self, path: str, name: str, rest: str) -> None:
        self.write(f"{path}/Cargo.toml", f'[package]\nname = "{name}"\n{rest}')
        self.write(f"{path}/src/lib.rs", "")

    def check(self) -> tuple[set[str], set[str]]:
        return differences(self.lane, guest_inputs(self.root, "deploy/guest.nix"))

    def test_the_list_must_equal_the_linked_packages(self) -> None:
        self.assertEqual(self.check(), (set(), set()))
        self.lane.remove("crates/build/**")
        self.assertEqual(self.check(), ({"crates/build/**"}, set()))
        self.lane += ["crates/build/**", "crates/dev/**"]
        self.assertEqual(self.check(), (set(), {"crates/dev/**"}))

    def test_a_new_dependency_is_missed(self) -> None:
        with (self.root / "crates/loud/Cargo.toml").open("a", encoding="utf-8") as manifest:
            manifest.write('[dependencies]\nlater = { path = "../later" }\n')
        self.assertEqual(self.check(), (set(), set()))
        with (self.root / "crates/core/Cargo.toml").open("a", encoding="utf-8") as manifest:
            manifest.write('[dependencies.later]\npath = "../later"\n')
        self.assertEqual(self.check(), ({"crates/later/**"}, set()))

    def test_changed_guest_features_are_reported(self) -> None:
        self.write("deploy/guest.nix", GUEST % '        features = [ "extra" ];\n')
        self.assertEqual(self.check(), ({"crates/loud/**", "crates/optional/**"}, set()))
        self.lane += ["crates/loud/**", "crates/optional/**"]
        self.assertEqual(self.check(), (set(), set()))
        self.write("deploy/guest.nix", GUEST % "")
        self.assertEqual(self.check(), (set(), {"crates/loud/**", "crates/optional/**"}))

    def test_compile_time_reads_are_needed_and_test_reads_are_not(self) -> None:
        for name in ("data/a.txt", "data/b.txt", "data/c.txt", "fixtures/set/one",
                     "crates/dev/src/shared.rs", "crates/dev/src/test.txt"):
            self.write(name, "")
        self.write("apps/app/src/lib.rs", """\
const A: &str = include_str!("../../../data/a.txt");
const B: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/b.txt"
));
#[path = "../../../crates/dev/src/shared.rs"]
mod shared;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod inline {
    const C: &str = include_str!("../../../data/c.txt");
}
""")
        self.write("apps/app/src/tests.rs", 'include_str!("../../../data/c.txt");\n')
        self.write("apps/app/build.rs", 'const SET: &str = "../../fixtures/set";\n')
        self.lane += ["crates/dev/src/shared.rs", "data/a.txt", "data/b.txt"]
        needed = guest_inputs(self.root, "deploy/guest.nix")
        self.assertEqual(needed, set(self.lane) | {"fixtures/set/**"})

    def assert_refused(self, message: str) -> None:
        with self.assertRaisesRegex(AssertionError, message):
            self.check()

    def test_a_negated_lane_pattern_is_refused(self) -> None:
        for pattern in ("!**/*.rs", "!c*/**", "!crates/core/**"):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(AssertionError, "exclude"):
                differences([*self.lane, pattern], set(self.lane))

    def test_a_path_outside_the_members_is_refused(self) -> None:
        manifest = self.root / "apps/app/Cargo.toml"
        original = manifest.read_text(encoding="utf-8")
        self.write("apps/app/Cargo.toml",
                   original + '[dependencies.stray]\npath = "../../vendor/stray"\n')
        self.assert_refused("outside the members")
        self.write("apps/app/Cargo.toml", original)
        with (self.root / "Cargo.toml").open("a", encoding="utf-8") as root:
            root.write('[patch.crates-io]\nserde = { path = "vendor/serde" }\n')
        self.assert_refused(r"\[patch\] with a path")

    def test_an_unscanned_build_script_or_library_is_refused(self) -> None:
        for rest, message in (('build = "gen.rs"\n', "build script"),
                              ('[lib]\npath = "code/lib.rs"\n', "library outside")):
            with self.subTest(rest=rest):
                self.package("crates/core", "core", rest)
                self.assert_refused(message)

    def test_a_program_outside_src_is_scanned(self) -> None:
        self.write("data/a.txt", "")
        with (self.root / "apps/app/Cargo.toml").open("a", encoding="utf-8") as manifest:
            manifest.write('[[bin]]\nname = "tool"\npath = "tool/main.rs"\n')
        self.write("apps/app/tool/main.rs", 'include_str!("../../../data/a.txt");\n')
        self.assertEqual(self.check(), ({"data/a.txt"}, set()))

    def test_an_unreadable_include_or_path_is_refused(self) -> None:
        for source in ('include_str!(r"../x");', 'include!{"x"}', 'include![ "x" ];',
                       'include_str!(SOME_PATH);', 'include!(concat!(env!("HOME"), "/x"));',
                       'include_str!(concat!("../../../data/", "x"));',
                       'include_str!(concat!("a/", "../../../x"));',
                       '#[cfg_attr(unix, path = "x")]\nmod m;', '#[path = r"x"]\nmod m;'):
            with self.subTest(source=source):
                self.write("apps/app/src/lib.rs", source + "\n")
                self.assert_refused("understood")
        self.write("apps/app/src/lib.rs",
                   '// include!{"x"}\ninclude!(concat!(env!("OUT_DIR"), "/x.rs"));\n')
        self.assertEqual(self.check(), (set(), set()))

    def test_a_build_script_stepping_upwards_is_refused(self) -> None:
        for step in ('.join("..").join("x")', '.join(r"..")', '.join("a/..")', '.push("..")'):
            with self.subTest(step=step):
                self.write("apps/app/build.rs", f"let path = manifest{step};\n")
                self.assert_refused("steps")
        self.write("apps/app/build.rs", 'let parent = name != "..";\n')
        self.assertEqual(self.check(), (set(), set()))

    def test_an_unreadable_guest_or_target_is_refused(self) -> None:
        for guest in ("", 'package = "app";\n', GUEST % "        buildNoDefaultFeatures = true;\n",
                      GUEST % "" + "rustPlatform.buildRustPackage { }\n"):
            with self.subTest(guest=guest), self.assertRaises(AssertionError):
                programs(guest)
        with self.assertRaises(AssertionError):
            holds('target_env = "musl"', "x86_64")


if __name__ == "__main__":
    unittest.main()
