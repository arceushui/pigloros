"""Print test-program count and size per package from Cargo's JSON messages."""
import collections
import json
import os
import sys

count = collections.Counter()
size = collections.Counter()
for line in open(sys.argv[1], encoding="utf-8"):
    if not line.startswith("{"):
        continue
    message = json.loads(line)
    path = message.get("executable")
    if message.get("reason") != "compiler-artifact" or not path:
        continue
    package = message["manifest_path"].split("/")[-2]
    count[package] += 1
    size[package] += os.path.getsize(path)
print(f"RESULT all programs {sum(count.values())} MiB {sum(size.values()) >> 20}")
for package, total in size.most_common(25):
    print(f"RESULT {package} programs {count[package]} MiB {total >> 20}")
