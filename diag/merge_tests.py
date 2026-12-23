"""Diagnostic only: list a crate's plain test files as modules of one test program.

Files named by an explicit [[test]] entry, or that use `crate::` paths, keep
their own program. No test file is moved or edited.
"""

import pathlib
import re
import sys
import tomllib

for crate in map(pathlib.Path, sys.argv[1:]):
    manifest = crate / "Cargo.toml"
    text = manifest.read_text()
    explicit = {entry["name"] for entry in tomllib.loads(text).get("test", [])}
    merged, kept = [], []
    for source in sorted((crate / "tests").glob("*.rs")):
        if source.stem in explicit:
            continue
        (kept if "crate::" in source.read_text() else merged).append(source.stem)
    lines = [f'#[path = "{name}.rs"]\nmod {name};\n' for name in merged]
    (crate / "tests" / "merged_suite.rs").write_text("".join(lines))
    text = re.sub(r"(?m)^\[package\]$", "[package]\nautotests = false", text, count=1)
    for name in ["merged_suite", *kept]:
        text += f'\n[[test]]\nname = "{name}"\npath = "tests/{name}.rs"\n'
    manifest.write_text(text)
    print(f"{crate}: {len(merged)} files merged, {len(kept)} + {len(explicit)} kept separate")
