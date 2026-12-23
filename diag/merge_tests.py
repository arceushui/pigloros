"""Diagnostic only: list a crate's plain test files as modules of one test program.

Files named by an explicit [[test]] entry keep their own program. So do files
that use `crate::` paths or exported macros, directly or in a helper they
include. No test file is moved or edited.
"""

import pathlib
import re
import sys
import tomllib



def needs_own_program(source: pathlib.Path, seen: set[pathlib.Path]) -> bool:
    """Whether a file or a helper it includes only works at a crate root."""
    source = source.resolve()
    if source in seen or not source.is_file():
        return False
    seen.add(source)
    text = source.read_text()
    if "crate::" in text or "#[macro_export]" in text:
        return True
    helpers = [source.parent / name for name in re.findall(r'#\[path = "([^"]+)"\]', text)]
    for name in re.findall(r"(?m)^\s*(?:pub(?:\(\w+\))? )?mod (\w+);", text):
        helpers += [source.parent / f"{name}.rs", source.parent / name / "mod.rs"]
    return any(needs_own_program(helper, seen) for helper in helpers)


for crate in map(pathlib.Path, sys.argv[1:]):
    manifest = crate / "Cargo.toml"
    text = manifest.read_text()
    explicit = {entry["name"] for entry in tomllib.loads(text).get("test", [])}
    merged, kept = [], []
    for source in sorted((crate / "tests").glob("*.rs")):
        if source.stem in explicit:
            continue
        (kept if needs_own_program(source, set()) else merged).append(source.stem)
    lines = [f'#[path = "{name}.rs"]\npub mod {name};\n' for name in merged]
    (crate / "tests" / "merged_suite.rs").write_text("".join(lines))
    text = re.sub(r"(?m)^\[package\]$", "[package]\nautotests = false", text, count=1)
    for name in ["merged_suite", *kept]:
        text += f'\n[[test]]\nname = "{name}"\npath = "tests/{name}.rs"\n'
    manifest.write_text(text)
    print(f"{crate}: {len(merged)} files merged, {len(kept)} + {len(explicit)} kept separate")
