#!/usr/bin/env python3
"""Find the Rust sources that Cargo compiles only under ``cfg(test)``.

``list`` reads ``cargo metadata --no-deps`` on stdin, follows the ``mod`` items
of every target and prints one ``--allow=<path>`` cargo-crap argument for each
source file that only a ``cfg(test)`` ``mod`` item (or an item nested below one)
reaches, and for each reviewed source below. ``drop`` removes the entries of those files from a cargo-crap JSON
report, so a baseline is compared under the same rule.

A source that no target reaches, or that any production path also reaches, is
never derived. A ``cfg`` written inside macro tokens never proves test-only. A
source that could hide a production use of a file fails ``list``.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from pathlib import Path

PREFIX = "--allow="
TEST_SUPPORT_REASON = (
    "compiled only under cfg(test) or the test-support feature, which "
    "scripts/check_test_support_features.py keeps out of every deployable build"
)
# Sources left out of the score that the cfg(test) rule cannot prove, each with why.
REVIEWED_SOURCES = {
    "crates/pos-reference/src/provider_admission/test_support.rs": TEST_SUPPORT_REASON,
    "crates/pos-reference/src/selector/installation/fixture.rs": TEST_SUPPORT_REASON,
}
# cargo-crap reads an allow entry as a glob, so only literal characters may pass.
LITERAL_PATH = re.compile(r"[A-Za-z0-9_./-]+")
TOKEN = re.compile(
    r"""
    (?P<skip>\s+|//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>(?:b|c)?r(?P<hashes>\#*)"(?P<raw_body>.*?)"(?P=hashes))
  | (?P<string>(?:b|c)?"(?P<body>(?:\\.|[^"\\])*)")
  | (?P<char>b?'(?:\\[^\n][^'\n]*|[^\\'\n])')
  | (?P<word>(?:r\#)?\w+)
  | (?P<punct>'(?=\w)|[^\w\s"'])
    """,
    re.VERBOSE | re.DOTALL,
)
BLOCK_COMMENT_EDGE = re.compile(r"/\*|\*/")
OUT_DIR = [("word", "env"), ("punct", "!"), ("punct", "("), ("string", "OUT_DIR")]
# Words that may stand before a `!` that negates a parenthesised expression.
KEYWORDS = {"break", "else", "if", "in", "match", "return", "while", "yield"}
OPENING = {"(": ")", "[": "]", "{": "}"}


class SourceError(RuntimeError):
    """A source file cannot be read or followed."""


def tokens(source: str) -> list[tuple[str, str]]:
    """Split Rust source into ``(kind, text)`` tokens without comments."""
    found: list[tuple[str, str]] = []
    position = 0
    while position < len(source):
        match = TOKEN.match(source, position)
        if match is None:
            raise SourceError(f"cannot read the token at offset {position}")
        position = match.end()
        kind = match.lastgroup
        if kind == "block":
            depth = 1
            while depth:
                edge = BLOCK_COMMENT_EDGE.search(source, position)
                if edge is None:
                    raise SourceError("unterminated block comment")
                depth += 1 if edge.group() == "/*" else -1
                position = edge.end()
        elif kind == "raw":
            found.append(("string", match.group("raw_body")))
        elif kind == "string":
            body = match.group("body")
            found.append(("escaped" if "\\" in body else "string", body))
        elif kind != "skip":
            found.append((kind, match.group()))
    return found


def group_end(stream: list[tuple[str, str]], start: int) -> int:
    """Return the index after the delimiter group that opens at ``start``."""
    closers: list[str] = []
    for index in range(start, len(stream)):
        kind, text = stream[index]
        if kind != "punct":
            continue
        if text in OPENING:
            closers.append(OPENING[text])
        elif closers and text == closers[-1]:
            closers.pop()
            if not closers:
                return index + 1
    raise SourceError("unbalanced delimiters")


def split_arguments(stream: list[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    """Split the inside of a delimiter group at its top-level commas."""
    arguments: list[list[tuple[str, str]]] = [[]]
    index = 0
    while index < len(stream):
        text = stream[index][1]
        if stream[index][0] == "punct" and text in OPENING:
            end = group_end(stream, index)
            arguments[-1].extend(stream[index:end])
            index = end
            continue
        if stream[index] == ("punct", ","):
            arguments.append([])
        else:
            arguments[-1].append(stream[index])
        index += 1
    return [argument for argument in arguments if argument]


def implies_test(predicate: list[tuple[str, str]]) -> bool:
    """Return whether a ``cfg`` predicate can only hold when ``test`` does."""
    if predicate == [("word", "test")]:
        return True
    if len(predicate) < 3 or predicate[1] != ("punct", "("):
        return False
    operands = [implies_test(operand) for operand in split_arguments(predicate[2:-1])]
    if predicate[0] == ("word", "all"):
        return any(operands)
    return predicate[0] == ("word", "any") and bool(operands) and all(operands)


def module_attributes(attributes: list[list[tuple[str, str]]], test: bool) -> tuple[bool, list[str], list[str]]:
    """Return whether a ``mod`` item requires test, its ``#[path]``s and its conditional ones."""
    own_test = False
    paths: list[str] = []
    conditional: list[str] = []
    for attribute in attributes:
        head = attribute[0] if attribute else None
        if head == ("punct", "$") and not test:
            raise SourceError("cannot follow a `#[$...]` attribute on a mod item; write the attribute out")
        if head == ("word", "cfg") and len(attribute) > 3:
            own_test = own_test or implies_test(attribute[2:-1])
        elif head in (("word", "path"), ("word", "cfg_attr")):
            for index, token in enumerate(attribute):
                if token != ("word", "path") or attribute[index + 1 : index + 2] != [("punct", "=")]:
                    continue
                kind, value = attribute[index + 2]
                if kind == "string":
                    (paths if head == token else conditional).append(value)
                elif not test:
                    raise SourceError("cannot follow this #[path]; write it as a string literal without escapes")
    return own_test, paths, conditional


def included(argument: list[tuple[str, str]], file: Path, package: Path, test: bool) -> Path | None:
    """Return the file an ``include!`` names, or ``None`` if it names no source to follow."""
    if argument[-1:] == [("punct", ",")]:
        argument = argument[:-1]
    if any(argument[index : index + 4] == OUT_DIR for index in range(len(argument))):
        return None
    if any(kind == "escaped" for kind, _ in argument):
        if test:
            return None
        raise SourceError("cannot follow this include!; write the path without escapes")
    if len(argument) == 1 and argument[0][0] == "string":
        return file.parent / argument[0][1]
    words = [text for kind, text in argument if kind == "word"]
    strings = [text for kind, text in argument if kind == "string"]
    if words == ["concat", "env"] and strings[:1] == ["CARGO_MANIFEST_DIR"]:
        return package / "".join(strings[1:]).lstrip("/")
    if test:
        return None
    raise SourceError("cannot follow this include!; name the file with a string literal or under OUT_DIR")


def module_files(base: Path, name: str) -> list[tuple[Path, bool]]:
    """Return ``(file, mod_rs)`` for both places ``mod name;`` may load from."""
    return [(base / f"{name}.rs", False), (base / name / "mod.rs", True)]


def macro_opening(stream: list[tuple[str, str]], index: int) -> int | None:
    """Return the index of the delimiter that opens a macro invocation at ``index``."""
    if stream[index][0] != "word" or stream[index][1] in KEYWORDS or stream[index + 1 : index + 2] != [("punct", "!")]:
        return None
    opening = index + 3 if stream[index][1] == "macro_rules" else index + 2
    kind, text = stream[opening] if opening < len(stream) else ("", "")
    return opening if kind == "punct" and text in OPENING else None


def children(file: Path, mod_rs: bool, test: bool, package: Path) -> list[tuple[Path, bool, bool | None]]:
    """Return ``(file, mod_rs, test)`` for every source that ``file`` may pull in.

    ``test`` is ``None`` for a production reach that rests on a bare name a macro is given.
    """
    stream = tokens(file.read_text(encoding="utf-8"))
    own_directory = file.parent if mod_rs else file.parent / file.stem
    # One frame per open brace: (inside cfg(test), directory of an inline mod).
    frames: list[tuple[bool, Path | None]] = []
    attributes: list[list[tuple[str, str]]] = []
    found: list[tuple[Path, bool, bool | None]] = []
    macro_end = 0
    index = 0
    while index < len(stream):
        kind, text = stream[index]
        following = stream[index + 1 : index + 4]
        inside_test = frames[-1][0] if frames else test
        directory = frames[-1][1] if frames else None
        if (kind, text) == ("punct", "#") and following[:1] == [("punct", "[")]:
            end = group_end(stream, index + 1)
            attributes.append(stream[index + 2 : end - 1])
            index = end
            continue
        if (kind, text) == ("word", "pub"):
            if following[:1] == [("punct", "(")]:
                index = group_end(stream, index + 1)
            else:
                index += 1
            continue
        if (kind, text) == ("word", "mod") and following[:1] == [("punct", "$")]:
            # A matcher reads `mod $name:ident`, and an inline module names no file.
            if not inside_test and following[2:] not in ([("punct", ":")], [("punct", "{")]):
                raise SourceError("cannot follow `mod $name;` in a macro; declare each module with a literal mod item")
        elif (kind, text) == ("word", "mod") and len(following) > 1 and following[0][0] == "word":
            name = following[0][1].removeprefix("r#")
            own_test, paths, conditional = module_attributes(attributes, inside_test)
            module_test = inside_test or (own_test and index >= macro_end)
            attributes = []
            if following[1] == ("punct", "{"):
                if conditional and not module_test:
                    raise SourceError("cannot follow a conditional #[path] on an inline mod; use #[cfg] on two mods")
                if paths:
                    inline = (directory or file.parent) / paths[0]
                else:
                    inline = (directory or own_directory) / name
                frames.append((module_test, inline))
                index += 3
                continue
            if following[1] == ("punct", ";"):
                found.extend(((directory or file.parent) / path, True, module_test) for path in paths + conditional)
                if not paths:
                    found.extend((*choice, module_test) for choice in module_files(directory or own_directory, name))
                index += 3
                continue
        # A macro repetition such as `$(#[$meta])*` keeps its attribute on the item after it.
        metavariable = kind == "word" and stream[index - 1] == ("punct", "$")
        if not (index < macro_end and (metavariable or (kind == "punct" and text in "$()*+?"))):
            attributes = []
        opening = macro_opening(stream, index)
        if opening is not None:
            end = group_end(stream, opening)
            argument = stream[opening + 1 : end - 1]
            if text == "include":
                target = included(argument, file, package, inside_test)
                if target is not None:
                    found.append((target, True, inside_test))
                index = end
                continue
            macro_end = max(macro_end, end)
            # A macro may declare a module for each bare name it is given.
            if not inside_test and all(kind == "word" or text in (",", ";") for kind, text in argument):
                for word_kind, word in argument:
                    if word_kind == "word":
                        choices = module_files(directory or own_directory, word.removeprefix("r#"))
                        found.extend((*choice, None) for choice in choices)
            index = opening
            continue
        if (kind, text) == ("punct", "{"):
            frames.append((inside_test, directory))
        elif (kind, text) == ("punct", "}"):
            if not frames:
                raise SourceError("unbalanced braces")
            frames.pop()
        index += 1
    if frames:
        raise SourceError("unbalanced braces")
    # A name with no file, such as a generated or compiled-out module, hides no source.
    return [child for child in found if child[0].is_file()]


def target_roots(package: dict) -> list[tuple[Path, bool]]:
    """Return ``(root file, compiled with cfg(test) only)`` for every target."""
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text(encoding="utf-8"))
    # An integration test without the libtest harness is not built with cfg(test).
    unharnessed = {entry.get("name") for entry in manifest.get("test", []) if entry.get("harness") is False}
    return [
        (Path(target["src_path"]), target["kind"] == ["test"] and target["name"] not in unharnessed)
        for target in package["targets"]
    ]


def test_only_sources(metadata: dict) -> tuple[list[str], list[str]]:
    """Return the test-only sources and the findings to report."""
    workspace = Path(metadata["workspace_root"]).resolve()
    reached: dict[bool | None, set[Path]] = {False: set(), True: set(), None: set()}
    # For each file reached through a bare macro argument, the file holding that macro.
    named_in: dict[Path, Path] = {}
    sources: set[Path] = set()
    failures: list[str] = []
    for package in metadata["packages"]:
        directory = Path(package["manifest_path"]).resolve().parent
        for folder, folders, names in os.walk(directory):
            folders[:] = [name for name in folders if name != "target" and not name.startswith(".")]
            sources.update(Path(folder, name) for name in names if name.endswith(".rs"))
        pending = [(root.resolve(), True, test) for root, test in target_roots(package)]
        seen: set[tuple[Path, bool, bool | None]] = set()
        while pending:
            item = pending.pop()
            if item in seen:
                continue
            seen.add(item)
            file, mod_rs, test = item
            reached[test].add(file)
            try:
                for child, child_mod_rs, child_test in children(file, mod_rs, bool(test), directory):
                    child = child.resolve()
                    # Whatever only a bare name reaches passes that on to what it declares.
                    if child_test is None or (test is None and not child_test):
                        named_in.setdefault(child, named_in.get(file, file))
                        child_test = None
                    pending.append((child, child_mod_rs, child_test))
            except (OSError, UnicodeError, SourceError) as error:
                failures.append(f"::error file={os.path.relpath(file, workspace)}::{error}")
    unreached = sources - reached[False] - reached[True] - reached[None]
    findings = sorted(f"{os.path.relpath(file, workspace)}: no target reaches it; it stays scored" for file in unreached)
    if failures:
        return [], findings + sorted(set(failures))
    listed: list[str] = []
    for file in sorted((reached[True] & reached[None]) - reached[False]):
        macro, kept = (os.path.relpath(path, workspace) for path in (named_in[file], file))
        findings.append(f"{kept}: stays scored: a macro in {macro} is given its name")
    for file in sorted(reached[True] - reached[False] - reached[None]):
        if not file.is_relative_to(workspace):
            continue
        path = file.relative_to(workspace).as_posix()
        # cargo-crap matches an allow entry against any trailing part of a path.
        namesakes = [other for other in sources if other != file and other.as_posix().endswith(f"/{path}")]
        if namesakes or not LITERAL_PATH.fullmatch(path):
            findings.append(f"{path}: cannot be named unambiguously; it stays scored")
        else:
            listed.append(path)
    return sorted(listed), findings


def drop(report: Path, arguments: Path) -> None:
    """Remove the listed sources' entries from a cargo-crap JSON report."""
    suffixes = tuple(f"/{line.removeprefix(PREFIX)}" for line in arguments.read_text(encoding="utf-8").splitlines())
    document = json.loads(report.read_text(encoding="utf-8"))
    document["entries"] = [
        entry for entry in document["entries"] if not f"/{entry['file']}".replace("\\", "/").endswith(suffixes)
    ]
    report.write_text(json.dumps(document), encoding="utf-8")


def main(argv: list[str]) -> int:
    if argv == ["list"]:
        listed, findings = test_only_sources(json.load(sys.stdin))
        for finding in findings:
            print(finding, file=sys.stderr)
        if any(finding.startswith("::error ") for finding in findings):
            return 1
        for path in sorted({*listed, *REVIEWED_SOURCES}):
            print(f"{PREFIX}{path}")
        return 0
    if len(argv) == 3 and argv[0] == "drop":
        drop(Path(argv[1]), Path(argv[2]))
        return 0
    print("usage: cargo_crap_test_sources.py list | drop REPORT.json ARGUMENTS", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
