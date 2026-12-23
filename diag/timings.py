"""Diagnostic only: summarise a cargo --timings report by what was built."""

import collections
import json
import re
import sys

html = open(sys.argv[1], encoding="utf-8").read()
found = re.search(r"UNIT_DATA\s*=\s*(\[.*?\]);\s*\n", html, re.S)
units = json.loads(found.group(1))
local = set(sys.argv[2].split(","))
groups = collections.defaultdict(lambda: [0, 0.0])
per_crate = collections.defaultdict(lambda: [0, 0.0])
for unit in units:
    where = "workspace" if unit["name"] in local else "dependency"
    target = unit.get("target", "")
    kind = "build script run" if "run" in unit.get("mode", "") else ("test program" if "(test)" in target or '"' in target and "test" in target else "library or binary")
    for table, key in ((groups, f"{where}: {kind}"), (per_crate, f"{where} {unit['name']}: {kind}")):
        table[key][0] += 1
        table[key][1] += unit["duration"]
print("SAMPLE", json.dumps(units[-1])[:600])
print("RESULT wall", round(max(u["start"] + u["duration"] for u in units)), "s units", len(units), "sum", round(sum(u["duration"] for u in units)), "s")
for table, count in ((groups, 20), (per_crate, 45)):
    for key, (number, seconds) in sorted(table.items(), key=lambda item: -item[1][1])[:count]:
        print(f"RESULT {seconds:8.0f} s {number:5d} units  {key}")
for unit in sorted(units, key=lambda u: -u["duration"])[:40]:
    print(f"RESULT single {unit['duration']:6.1f} s start {unit['start']:6.0f} {unit['name']} {unit.get('target', '')}")
