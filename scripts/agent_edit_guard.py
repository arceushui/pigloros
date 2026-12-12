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
    "Cargo.lock is not edited by hand (AGENTS.md 'Agent rules'). Run "
    "`cargo generate-lockfile`, restoring main's lock first after a merge."
)
COMMENT_REASON = (
    "New or changed Rust comment lines must not cite ADR, Redmine, ticket or PR "
    "numbers (AGENTS.md 'Agent rules'). Reword the comment without the reference."
)
REFERENCE = re.compile(r"\bADR[- ]?\d+|\bRedmine\b|\bPR\s*#?\d+|#\d{3,}", re.IGNORECASE)
COMMENT_START = re.compile(r"//|/\*|^\s*\*")


def comment_text(line: str) -> str:
    match = COMMENT_START.search(line)
    return line[match.start():] if match else ""


def added_lines(old: str, new: str) -> list[str]:
    seen = set(old.splitlines())
    return [line for line in new.splitlines() if line not in seen]


def check_edit(tool_name: str, tool_input: dict) -> Verdict:
    path = tool_input.get("file_path")
    if not isinstance(path, str):
        return None
    if os.path.basename(path) == "Cargo.lock":
        return DENY, LOCK_REASON
    if not path.endswith(".rs"):
        return None
    if tool_name == "Edit":
        old = tool_input.get("old_string", "")
        new = tool_input.get("new_string", "")
    else:
        new = tool_input.get("content", "")
        try:
            with open(path, encoding="utf-8") as handle:
                old = handle.read()
        except OSError:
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
    if not isinstance(payload, dict) or payload.get("tool_name") not in ("Edit", "Write"):
        return 0
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0
    verdict = check_edit(payload["tool_name"], tool_input)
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
