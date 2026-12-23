"""Convert a crate's integration tests into one test program (tests/suite.rs).

usage: to_suite.py CRATE_DIR [--keep NAME]...
"""
import pathlib, re, sys, tomllib

crate = pathlib.Path(sys.argv[1]); keep = {sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--keep"}
tests = crate / "tests"; manifest = crate / "Cargo.toml"; text = manifest.read_text()
features = {}
for entry in tomllib.loads(text).get("test", []):
    if set(entry) - {"name", "required-features", "path"}:
        keep.add(entry["name"])
    features[entry["name"]] = entry.get("required-features", [])
files = sorted(p for p in tests.glob("*.rs") if p.stem != "suite")
DECL = re.compile(r'(?m)^(?:#\[path = "(?P<path>[^"]+)"\]\n)?(?:pub(?:\(\w+\))? )?mod (?P<name>\w+);\n')
shared, modules, nightly, warn = {}, [], False, []
for source in files:
    if source.stem in keep: continue
    body = source.read_text()
    for m in DECL.finditer(body):
        target = m["path"] or (f'{m["name"]}.rs' if (tests / f'{m["name"]}.rs').exists() else f'{m["name"]}/mod.rs')
        if target.startswith(source.stem + "/"): continue
        shared.setdefault(m["name"], set()).add(target)
for name, targets in shared.items():
    if len(targets) > 1: warn.append(f"shared module {name} has several sources: {sorted(targets)}")
for source in files:
    if source.stem in keep: continue
    body = source.read_text()
    names = [m["name"] for m in DECL.finditer(body) if m["name"] in shared]
    body = DECL.sub(lambda m: "" if m["name"] in shared else m[0], body)
    if "feature(coverage_attribute)" in body:
        nightly = True
        body = body.replace("#![cfg_attr(coverage_nightly, feature(coverage_attribute))]\n", "")
    body = re.sub(r"\bcrate::(\w+)\(", r"self::\1(", body)
    if "crate::" in body: warn.append(f"{source.name}: other crate:: path")
    for name in names:
        body = re.sub(rf"(?<![\w:]){name}::", f"crate::{name}::", body)
    body = re.sub(r"\n{3,}", "\n\n", body).lstrip("\n")
    source.write_text(body)
    gate = features.get(source.stem, [])
    attr = "" if not gate else f'#[cfg(feature = "{gate[0]}")]\n' if len(gate) == 1 else "#[cfg(all(" + ", ".join(f'feature = "{g}"' for g in gate) + "))]\n"
    modules.append(f"{attr}mod {source.stem};\n")
out = "//! Integration tests of this crate, built as one test program.\n"
if nightly: out += "#![cfg_attr(coverage_nightly, feature(coverage_attribute))]\n"
out += "\n"
for name, targets in sorted(shared.items()):
    target = sorted(targets)[0]
    out += ("" if target in (f"{name}.rs", f"{name}/mod.rs") else f'#[path = "{target}"]\n') + f"pub mod {name};\n"
(tests / "suite.rs").write_text(out + "\n" + "".join(modules))
text = re.sub(r"(?m)^\[\[test\]\]\n(?:[^\[\n][^\n]*\n)*\n?", lambda m: m[0] if any(f'name = "{k}"' in m[0] for k in keep) else "", text)
entries = '[[test]]\nname = "suite"\n\n' + "".join(f'[[test]]\nname = "{k}"\n\n' for k in sorted(keep) if f'name = "{k}"' not in text)
text = re.sub(r"(?m)^\[package\]\n", "[package]\nautotests = false\n", text, count=1) if "autotests" not in text else text
text = text.replace("[lints]\n", entries + "[lints]\n", 1)
manifest.write_text(text)
print(f"{crate}: {len(modules)} modules, kept {sorted(keep)}, shared {sorted(shared)}"); print("\n".join(warn))
