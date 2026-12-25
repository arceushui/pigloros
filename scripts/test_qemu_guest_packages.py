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

import functools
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

PROGRAM = re.compile(r'^ *pname = "([^"]+)";\n *package = "([^"]+)";\n(?: *bins = \[([^\]]*)\];\n)?'
                     r"(?: *features = \[([^\]]*)\];\n)?( *\};)?", re.MULTILINE)
# Anything that would make the guest build something PROGRAM does not describe.
OTHER_BUILDS = re.compile(r"buildRustPackage|buildPackage|cargoBuild|craneLib")
FEATURE_SWITCHES = re.compile(r"(?i)no-?default-?features|all-?features")
CFG = re.compile(r"cfg\((.*)\)\Z")

CFG_ATTRIBUTE = re.compile(r"#(!?)\[\s*cfg\s*\(")
MODULE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")
# A module declaration with the attributes before it.
DECLARATION = re.compile(r"((?:#\[[^\]]*\]\s*)*)(?<![\w])" + MODULE.pattern)
# An item that a comma does not end.
ITEM = re.compile(r'(?:pub(?:\([^)]*\))?\s+)?(?:(?:unsafe|async|extern(?:\s+"[^"]*")?)\s+)*'
                  r"(?:fn|mod|impl|struct|enum|trait|union|type|static|const|use|let|macro_rules!)(?!\w)")
PATH_ATTRIBUTE = re.compile(r'#\[path = "([^"]+)"\]')
# Comments and literals are matched so that only code is left for ``code``: every
# ``include*!`` and every attribute that may name a path.
CODE = re.compile(r"""//[^\n]*|/\*.*?\*/|(?<!\w)b?r(\#*)".*?"\1|"(?:[^"\\]|\\.)*"|'(?:[^'\\\n]|\\.[^'\n]*)'
                  |(?P<code>\binclude(?:_str|_bytes)?!\s*[(\[{]|\#!?\[\s*(?:path|cfg_attr)\b)""",
                  re.DOTALL | re.VERBOSE)
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
PLAIN = re.compile(r'"([^"\\]*)"')
CONDITIONAL_PATH = re.compile(r"#!?\[\s*cfg_attr\b[^\]]*\bpath\s*=")
# A build script stepping upwards one component at a time.
PARENT_STEP = re.compile(r'\b(?:join|push|new|from)\(\s*r?#*"(?:[^"\n]*/)?\.\."'
                         r"|\.\s*(?:parent|pop)\s*\(|\bancestors\s*\(")
PARENT_LITERAL = re.compile(r'"((?:[^"\\\n]*/)?\.\./[^"\\\n]*)"')


def programs(guest: str) -> list[tuple[str, list[str], list[str]]]:
    """Return the package, features and binaries of every Rust program the guest builds."""
    code = re.sub(r"(?m)^\s*#.*$", "", guest)
    found = PROGRAM.findall(code)
    if not found or len(found) != len(re.findall(r"\bpackage = ", code)):
        raise AssertionError("a guest program is not in the understood shape")
    if OTHER_BUILDS.search(code) or any(not program[-1] for program in found):
        raise AssertionError("the guest builds Rust in a way this test does not understand")
    return [(package, re.findall(r'"([^"]+)"', features), re.findall(r'"([^"]+)"', bins) or [name])
            for name, package, bins, features, _ in found]


def split_arguments(text: str) -> list[str]:
    arguments, depth, start = [], 0, 0
    for index, character in enumerate(text):
        depth += {"(": 1, ")": -1}.get(character, 0)
        if character == "," and depth == 0:
            arguments.append(text[start:index])
            start = index + 1
    return [argument.strip() for argument in [*arguments, text[start:]] if argument.strip()]


def target_predicates(architecture: str) -> dict[str, bool]:
    return {
        "unix": True,
        "windows": False,
        'target_os = "linux"': True,
        'target_os = "windows"': False,
        'target_os = "macos"': False,
        'target_arch = "wasm32"': False,
        'target_arch = "x86_64"': architecture == "x86_64",
        'target_arch = "aarch64"': architecture == "aarch64",
    }


def evaluate(predicate: str, architecture: str, features: frozenset[str]) -> bool | None:
    """Evaluate a ``cfg`` predicate for a guest build; ``None`` when undecided."""
    predicate = predicate.strip().removesuffix(",").strip()
    call = re.fullmatch(r"(all|any|not)\s*\((.*)\)", predicate, re.DOTALL)
    if call:
        values = [evaluate(argument, architecture, features)
                  for argument in split_arguments(call.group(2))]
        if call.group(1) == "not":
            return None if values[0] is None else not values[0]
        decisive = call.group(1) == "any"
        if decisive in values:
            return decisive
        return None if None in values else not decisive
    if predicate == "test":
        return False
    feature = re.fullmatch(r'feature\s*=\s*"([^"]+)"', predicate)
    if feature:
        return feature.group(1) in features
    return target_predicates(architecture).get(predicate)


def holds(predicate: str, architecture: str) -> bool:
    """Whether a manifest's target predicate holds for a guest of ``architecture``."""
    value = evaluate(predicate, architecture, frozenset())
    if value is None:
        raise AssertionError(f"unknown target predicate: {predicate}")
    return value


def mask_comments(text: str) -> str:
    """Blank comments only."""
    return CODE.sub(lambda found: " " if found.group().startswith(("//", "/*")) else found.group(), text)


@functools.lru_cache(maxsize=None)
def mask(text: str) -> str:
    """Blank comments and literals, keeping every other character in place."""
    def blank(found: re.Match[str]) -> str:
        if found.group("code") is not None:
            return found.group()
        kept = re.sub(r"[^\n]", " ", found.group())
        return f'"{kept[1:-1]}"' if found.group().startswith('"') else kept

    return CODE.sub(blank, text)


def closing(masked: str, opening: int) -> int:
    """Return the position after the bracket that closes the one at ``opening``."""
    depth = 0
    for index in range(opening, len(masked)):
        depth += (masked[index] in "([{") - (masked[index] in ")]}")
        if not depth:
            return index + 1
    return len(masked)


def item_end(masked: str, start: int) -> int:
    """Return where the item, field, arm or statement at ``start`` ends.

    Stopping early only keeps more code, which can only add reads.
    """
    stops = ";" if ITEM.match(masked, start) else ";,"
    index = start
    while index < len(masked):
        character = masked[index]
        if character == "{":
            end = closing(masked, index)
            following = re.compile(r"\s*[;,]").match(masked, end)
            return following.end() if following else end
        if character in "([":
            index = closing(masked, index)
            continue
        if character in stops:
            return index + 1
        if character in ")]}":
            return index
        index += 1
    return index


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


@functools.lru_cache(maxsize=None)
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

    def builds(self, package: str, features: list[str], architecture: str):
        """Return each member ``cargo build --package`` compiles with its ``cfg`` features."""
        # A node is a member built for the target or for the build host.
        enabled: dict[tuple[str, bool], set[str]] = {}
        pending = [((self.paths[package], False), {"default", *features})]
        while pending:
            node, added = pending.pop()
            if node in enabled and added <= enabled[node]:
                continue
            enabled.setdefault(node, set()).update(added)
            pending.extend(self.expand(node, enabled[node], architecture))
        return [(path, self.expand_features((path, host), found)) for (path, host), found in
                enabled.items()]

    def linked(self, package: str, features: list[str], architecture: str) -> set[str]:
        return {path for path, _ in self.builds(package, features, architecture)}

    def resolve(self, path: str, features: set[str]):
        """Return the feature values, activated dependencies and forwarded features."""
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
        # ``key/feature`` on an optional dependency also enables the feature ``key``.
        optional = self.optional_dependencies(path)
        for key, _, weak in forwarded:
            if not weak and key in optional and key in table and key not in seen:
                return self.resolve(path, {*features, key})
        return seen, activated, forwarded

    def optional_dependencies(self, path: str) -> set[str]:
        manifest = self.manifests[path]
        return {
            key
            for content in [manifest, *manifest.get("target", {}).values()]
            for name in ("dependencies", "build-dependencies")
            for key, spec in content.get(name, {}).items()
            if isinstance(spec, dict) and spec.get("optional")
        }

    def expand_features(self, node: tuple[str, bool], features: set[str]) -> frozenset[str]:
        seen, _, forwarded = self.resolve(node[0], features)
        table = self.manifests[node[0]].get("features", {})
        named = {value[4:] for values in table.values() for value in values
                 if value.startswith("dep:")}
        implicit = self.optional_dependencies(node[0]) - named
        enabled = seen | {key for key, _, weak in forwarded if not weak}
        return frozenset((seen & table.keys()) | (enabled & implicit))

    def expand(self, node: tuple[str, bool], features: set[str], architecture: str):
        path, host = node
        _, activated, forwarded = self.resolve(path, features)
        for name, build in (("dependencies", host), ("build-dependencies", True)):
            for key, target, optional, wanted in self.dependencies(path, name, architecture):
                if optional and key not in activated:
                    continue
                extra = {feature for named, feature, _ in forwarded if named == key}
                yield (target, build), {*wanted, *extra}


@functools.lru_cache(maxsize=None)
def production(text: str, architecture: str, features: frozenset[str]):
    """Drop what the build's ``cfg`` removes; also return the modules dropped."""
    masked = mask(text)
    removed: list[tuple[int, int]] = []
    dropped: list[tuple[str, str | None]] = []
    for found in CFG_ATTRIBUTE.finditer(masked):
        start = found.start()
        if any(low <= start < high for low, high in removed):
            continue
        opening = found.end() - 1
        predicate = mask_comments(text[opening + 1:closing(masked, opening) - 1])
        if evaluate(predicate, architecture, features) is not False:
            continue
        index = closing(masked, masked.index("[", start))
        if found.group(1):
            # An inner attribute removes the file only when it heads the file.
            if not re.sub(r"#!\[[^\]]*\]", "", masked[:start]).strip():
                return "", dropped
            continue
        explicit = None
        while True:
            index = re.compile(r"\s*").match(masked, index).end()
            if not masked.startswith("#[", index):
                break
            attribute = PATH_ATTRIBUTE.match(text, index)
            explicit = attribute.group(1) if attribute else explicit
            index = closing(masked, index + 1)
        module = MODULE.match(masked, index)
        if module:
            dropped.append((module.group(1), explicit))
        removed.append((start, item_end(masked, index)))
    for low, high in reversed(removed):
        text = text[:low] + re.sub(r"[^\n]", " ", text[low:high]) + text[high:]
    return text, dropped


@functools.lru_cache(maxsize=None)
def declarations(text: str) -> list[str]:
    """Return the modules declared without a ``path`` attribute."""
    return [name for attributes, name in DECLARATION.findall(mask(text)) if "path" not in attributes]


def build_sources(root: pathlib.Path, package: str, architecture: str,
                  features: frozenset[str]) -> dict[str, str]:
    """Return the compiled text of the Rust files of a package's build."""
    texts: dict[str, str] = {}
    excluded: set[str] = set()
    declared: set[str] = set()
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
        texts[name], dropped = production(source.read_text(encoding="utf-8"), architecture, features)
        directory, stem = posixpath.split(name.removesuffix(".rs"))
        if stem not in ("lib", "main", "mod"):
            directory = f"{directory}/{stem}"
        for module, explicit in dropped:
            if explicit:
                excluded.add(posixpath.normpath(f"{posixpath.dirname(name)}/{explicit}"))
            else:
                excluded |= {f"{directory}/{module}.rs", f"{directory}/{module}"}
        for module in declarations(texts[name]):
            declared |= {f"{directory}/{module}.rs", f"{directory}/{module}"}
    return {
        name: text for name, text in texts.items()
        if not any(workspace.is_within(name, path) for path in excluded - declared)
    }


def module_file(root: pathlib.Path, directory: str, module: str, name: str) -> str:
    for candidate in (f"{directory}/{module}.rs", f"{directory}/{module}/mod.rs"):
        if (root / candidate).is_file():
            return candidate
    raise AssertionError(f"{name}: the file of module {module} is not found")


def outside_reads(root: pathlib.Path, package: str, architecture: str,
                  features: frozenset[str]) -> set[str]:
    """Return what a package's build reads outside its own directory."""
    found: set[str] = set()
    # A module directory is given only for a file reached by ``include!`` or a
    # path: the files under src/ are all scanned already.
    pending: list[tuple[str, str, str | None]] = [
        (name, text, None)
        for name, text in build_sources(root, package, architecture, features).items()
    ]
    # A file under src/ is walked again with its directory when a path loads it.
    walked = {(name, directory) for name, _, directory in pending}

    def follow(target: str, directory: str) -> None:
        if (target, directory) not in walked:
            walked.add((target, directory))
            source = (root / target).read_text(encoding="utf-8")
            pending.append((target, production(source, architecture, features)[0], directory))

    while pending:
        name, text, directory = pending.pop()
        reads = list(included(text, name, package))
        if name == f"{package}/build.rs":
            if PARENT_STEP.search(mask_comments(text)):
                raise AssertionError(f"{name}: a path stepping upwards is not understood")
            reads += [(posixpath.normpath(f"{package}/{literal}"), False)
                      for literal in PARENT_LITERAL.findall(text)]
        for target, compiled in reads:
            inside = workspace.is_within(target, package)
            if target.startswith("../") or not (inside or (root / target).exists()):
                raise AssertionError(f"{name} reads {target}, which is not in the repository")
            if not inside:
                found.add(target)
            if compiled and (root / target).is_file():
                follow(target, posixpath.dirname(target))
        if directory is not None:
            for module in declarations(text):
                child = module_file(root, directory, module, name)
                if not workspace.is_within(child, package):
                    found.add(child)
                follow(child, f"{directory}/{module}")
    return found


def guest_inputs(root: pathlib.Path, guest: str) -> set[str]:
    """Return the trigger patterns a lane needs for the workspace inputs of ``guest``."""
    members = Workspace(root)
    built: set[tuple[str, str, frozenset[str]]] = set()
    for package, features, binaries in programs((root / guest).read_text(encoding="utf-8")):
        for program in members.manifests[members.paths[package]].get("bin", []):
            top = posixpath.normpath(program.get("path", "src")).split("/")[0]
            if program.get("name") in binaries and top in workspace.TEST_ONLY_DIRECTORIES:
                raise AssertionError(f"{package}: a guest program under {top}/ is not scanned")
        for architecture in ARCHITECTURES:
            built |= {(path, architecture, enabled)
                      for path, enabled in members.builds(package, features, architecture)}
    packages = {path for path, _, _ in built}
    reads = set().union(*(outside_reads(root, *build) for build in built))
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
        for step in ('.join("..").join("x")', '.join(r"..")', '.join("a/..")', '.push("..")',
                     ".parent()", ".ancestors().nth(2)", ".pop()"):
            with self.subTest(step=step):
                self.write("apps/app/build.rs", f"let path = manifest{step};\n")
                self.assert_refused("stepping upwards")
        self.write("apps/app/build.rs", 'let parent = name != "..";\n')
        self.assertEqual(self.check(), (set(), set()))

    def test_compiled_files_outside_src_are_followed(self) -> None:
        self.write("data/a.txt", "")
        self.write("apps/app/src/lib.rs",
                   'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/mod.rs"));\n')
        self.write("apps/app/tests/support/mod.rs",
                   "pub mod one;\nmod two;\n#[cfg(test)]\nmod absent;\n")
        self.write("apps/app/tests/support/one.rs", "mod deeper;\n")
        self.write("apps/app/tests/support/one/deeper.rs", "")
        self.write("apps/app/tests/support/two/mod.rs", "")
        self.assertEqual(self.check(), (set(), set()))
        for name in ("mod.rs", "one.rs", "one/deeper.rs", "two/mod.rs"):
            path = self.root / "apps/app/tests/support" / name
            original = path.read_text(encoding="utf-8")
            up = "../" * len(path.relative_to(self.root).parts[:-1])
            path.write_text(f'{original}include_str!("{up}data/a.txt");\n', encoding="utf-8")
            with self.subTest(name=name):
                self.assertEqual(self.check(), ({"data/a.txt"}, set()))
            path.write_text(original, encoding="utf-8")
        self.write("apps/app/tests/support/one.rs", "mod gone;\n")
        self.assert_refused("module gone is not found")

    def test_features_decide_what_is_compiled(self) -> None:
        self.write("data/a.txt", "")
        self.write("apps/app/src/lib.rs", '#[cfg(feature = "extra")]\n#[path = "../tests/w.rs"]\n'
                   "mod w;\n")
        self.write("apps/app/tests/w.rs", '#![cfg(any(test, feature = "extra"))]\n'
                   'include_str!("../../../data/a.txt");\n')
        self.assertEqual(self.check(), (set(), set()))
        self.write("deploy/guest.nix", GUEST % '        features = [ "extra" ];\n')
        self.lane += ["crates/loud/**", "crates/optional/**"]
        self.assertEqual(self.check(), ({"data/a.txt"}, set()))

    def test_a_file_loaded_by_path_has_its_modules_resolved_beside_it(self) -> None:
        self.write("contracts/a.txt", "")
        self.write("apps/app/src/lib.rs",
                   '#[cfg(test)]\n#[path = "m/declaration.rs"]\nmod declaration;\n')
        self.write("apps/app/build.rs", '#[path = "src/m/compiler.rs"]\nmod compiler;\n')
        self.write("apps/app/src/m/compiler.rs", "mod declaration;\n")
        self.write("apps/app/src/m/declaration.rs", 'include_str!("../../../../contracts/a.txt");\n')
        self.lane.append("contracts/a.txt")
        self.assertEqual(self.check(), (set(), set()))

    def test_only_the_features_cargo_enables_are_set(self) -> None:
        self.package("crates/core", "core", """\
[features]
loud = ["dep:hidden"]
on = ["serde/derive", "tokio/rt", "weak?/std", "hidden/std"]
tokio = ["plain"]
plain = []
[dependencies]
hidden = { version = "1", optional = true }
serde = { version = "1", optional = true }
tokio = { version = "1", optional = true }
weak = { version = "1", optional = true }
""")
        members = Workspace(self.root)
        for features, expected in (
            ({"default"}, set()),
            ({"loud"}, {"loud"}),
            ({"on"}, {"on", "serde", "tokio", "plain"}),
            ({"weak"}, {"weak"}),
        ):
            with self.subTest(features=features):
                self.assertEqual(members.expand_features(("crates/core", False), features), expected)

    def test_a_comment_in_a_predicate_is_not_evaluated(self) -> None:
        self.write("contracts/a.txt", "")
        self.write("apps/app/src/lib.rs", '#[cfg(all(/* not, test, */ unix))]\n'
                   'const A: &str = include_str!("../../../contracts/a.txt");\n')
        self.lane.append("contracts/a.txt")
        self.assertEqual(self.check(), (set(), set()))

    def test_quote_character_literals_do_not_hide_an_include(self) -> None:
        self.write("contracts/a.txt", "")
        self.write("apps/app/src/lib.rs", "const Q: [char; 2] = ['\\'','\"'];\n"
                   'const A: &str = include_str!("../../../contracts/a.txt");\n')
        self.lane.append("contracts/a.txt")
        self.assertEqual(self.check(), (set(), set()))

    def test_a_removed_block_ends_at_its_own_brace(self) -> None:
        for name in ("contracts/a.txt", "contracts/b.txt"):
            self.write(name, "")
        self.write("apps/app/src/lib.rs", """\
#[cfg(test)]
mod tests {
    const JSON: &str = r#"
}
"#;
    const C: &str = include_str!("../../../contracts/b.txt");
}
const A: &str = include_str!("../../../contracts/a.txt");
struct S {
    #[cfg(test)]
    field: u8}
const B: &str = include_str!("../../../contracts/b.txt");
""")
        self.lane += ["contracts/a.txt", "contracts/b.txt"]
        self.assertEqual(self.check(), (set(), set()))
        self.write("apps/app/src/lib.rs", 'mod tests {\n    #![cfg(test)]\n}\n'
                   'const A: &str = include_str!("../../../contracts/a.txt");\n')
        self.lane.remove("contracts/b.txt")
        self.assertEqual(self.check(), (set(), set()))

    def test_a_guest_program_under_a_test_directory_is_refused(self) -> None:
        for directory in ("tests", "benches", "examples"):
            self.write("apps/app/Cargo.toml", '[package]\nname = "app"\n[[bin]]\n'
                       f'name = "subject"\npath = "{directory}/subject.rs"\n')
            with self.subTest(directory=directory):
                self.assert_refused("is not scanned")

    def test_an_unreadable_guest_or_target_is_refused(self) -> None:
        for guest in ("", 'package = "app";\n', GUEST % "        buildNoDefaultFeatures = true;\n",
                      GUEST % "" + "rustPlatform.buildRustPackage { }\n"):
            with self.subTest(guest=guest), self.assertRaises(AssertionError):
                programs(guest)
        with self.assertRaises(AssertionError):
            holds('target_env = "musl"', "x86_64")


if __name__ == "__main__":
    unittest.main()
