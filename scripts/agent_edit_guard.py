#!/usr/bin/env python3
"""Claude Code PreToolUse guard for Edit and Write calls in this repository.

It enforces two owner rules (see the rule table in AGENTS.md):

* ``Cargo.lock`` is never edited by hand; only ``cargo generate-lockfile``
  writes it.
* New or changed lines in Rust comments carry no ADR, Redmine, ticket or PR
  numbers. Lines already in the file are not judged.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Optional, Tuple

DENY = "deny"
Verdict = Optional[Tuple[str, str]]

LOCK_REASON = (
    "Cargo.lock is not edited by hand, in the root or in a nested crate "
    "(AGENTS.md 'Agent rules'). Run `cargo generate-lockfile` in that directory, "
    "restoring main's lock first after a merge."
)
COMMENT_REASON = (
    "New or changed Rust comment lines must not cite ADR, Redmine, ticket or PR "
    "numbers (AGENTS.md 'Agent rules'). Reword the comment without the reference."
)
REFERENCE = re.compile(
    r"\bADR[- ]?\d+"
    r"|(?i:\bRedmine\b)"
    r"|\bPR[ -]?#?\d+"
    r"|(?i:\b(?:issue|ticket)[ -]?#\d+)"
    r"|(?i:\bticket[ -]\d{3,})"
    r"|(?<![\w&])#\d{2,5}\b"
)
BLOCK_CONTINUATION = re.compile(r"^\s*\*(?:\s|/|$)")
RAW_STRING = re.compile(r'r(#*)"')


def skip_literal(line: str, index: int) -> int:
    """Return the index after a string, raw string or char literal starting at `index`.

    Returns `index` when no literal starts there, and `len(line)` when the
    literal runs past the end of the line.
    """
    char = line[index]
    if char == "'":
        if line.startswith("\\", index + 1):
            end = line.find("'", index + 3)
            return end + 1 if end != -1 else index
        if line.startswith("'", index + 2):
            return index + 3
        return index
    raw = RAW_STRING.match(line, index) if char == "r" else None
    if raw:
        start = index - 1 if index > 0 and line[index - 1] in "bc" else index
        before = line[start - 1] if start > 0 else " "
        raw = None if before.isalnum() or before == "_" else raw
    if raw:
        end = line.find('"' + raw.group(1), raw.end())
        return end + 1 + len(raw.group(1)) if end != -1 else len(line)
    if char == '"':
        pos = index + 1
        while pos < len(line):
            if line[pos] == "\\":
                pos += 1
            elif line[pos] == '"':
                return pos + 1
            pos += 1
        return len(line)
    return index


def comment_text(line: str) -> str:
    """Return the comment part of a Rust line, ignoring `//` inside literals.

    A `/* ... */` comment is judged only on its opening line and on lines
    that start with `*`. Lines are judged one at a time, so the inside of a
    multi-line string is read as code, and a bare digit reference such as a
    `#123` hex colour in a comment is denied; reword the comment.
    """
    if BLOCK_CONTINUATION.match(line):
        return line
    index = 0
    while index < len(line):
        if line.startswith(("//", "/*"), index):
            return line[index:]
        after = skip_literal(line, index)
        index = after if after > index else index + 1
    return ""


def added_lines(old: str, new: str) -> list[str]:
    """Lines of `new` whose stripped text is not already somewhere in `old`.

    A new line that duplicates an existing line anywhere in the old text is
    treated as unchanged.
    """
    seen = {line.strip() for line in old.splitlines()}
    return [line for line in new.splitlines() if line.strip() not in seen]


def check_edit(tool_name: str, tool_input: dict, cwd: str = "") -> Verdict:
    path = tool_input.get("file_path")
    if not isinstance(path, str):
        return None
    if cwd and not os.path.isabs(path):
        path = os.path.join(cwd, path)
    if os.path.basename(path) == "Cargo.lock":
        return DENY, LOCK_REASON
    if not path.endswith(".rs"):
        return None
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return None
        for edit in edits:
            if isinstance(edit, dict):
                verdict = check_edit("Edit", {**edit, "file_path": path})
                if verdict is not None:
                    return verdict
        return None
    if tool_name == "Edit":
        old = tool_input.get("old_string", "")
        new = tool_input.get("new_string", "")
    else:
        new = tool_input.get("content", "")
        try:
            with open(path, encoding="utf-8") as handle:
                old = handle.read()
        except (OSError, ValueError):
            old = ""
    if not isinstance(old, str) or not isinstance(new, str):
        return None
    for line in added_lines(old, new):
        if REFERENCE.search(comment_text(line)):
            return DENY, COMMENT_REASON
    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    if not isinstance(payload, dict) or payload.get("tool_name") not in ("Edit", "Write", "MultiEdit"):
        return 0
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0
    cwd = payload.get("cwd")
    verdict = check_edit(payload["tool_name"], tool_input, cwd if isinstance(cwd, str) else "")
    if verdict is not None:
        json.dump(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": verdict[0],
                    "permissionDecisionReason": verdict[1],
                }
            },
            sys.stdout,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
