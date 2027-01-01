#!/usr/bin/env python3
"""Make the CNR1 of each client and mode from what the tests of the clients keep.

A CNR1 names the reviewer of the client, case and recording files it was made from, so none is
made for a client whose present files no recorded review covers. The program that makes one builds the
corpus from the family files, the kept transcripts and the main path's expected records; the
main path's record of both modes must be there, or nothing is made.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_identity  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CLIENTS = ["command-line", "web"]
MODES = ["local", "air-gapped"]
DECLARATION = "docs/conformance/client-independence-declaration.md"
AUDIT = "docs/conformance/client-shared-code-audit.md"
NOT_REVIEWED = "no CNR1: not yet reviewed by a reviewer who wrote neither client"


def made(program: Path, request: dict, output: Path) -> bool:
    """Run the program and say whether it made a report whose mandatory families passed."""
    with tempfile.TemporaryDirectory() as folder:
        asked = Path(folder) / "request.json"
        asked.write_text(json.dumps(request), encoding="utf-8")
        ran = subprocess.run([program, asked, output], capture_output=True, text=True)
    name = f"{request['client']} {request['mode']}"
    print(f"{name}: {ran.stdout.strip() or ran.stderr.strip()}")
    return ran.returncode == 0 and not json.loads(ran.stdout)["failed"]


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--program", type=Path, required=True, help="`pos-reference-client-cnr1`"
    )
    parser.add_argument("--transcripts", type=Path, required=True, help="the kept transcripts")
    parser.add_argument("--output", type=Path, required=True, help="where the reports go")
    parser.add_argument("--pos", type=Path, help="the built `pos` program, for the web client")
    parser.add_argument("--client", action="append", choices=CLIENTS, help="default: both")
    chosen = parser.parse_args(arguments)
    missing = [
        mode
        for mode in MODES
        if not (chosen.transcripts / f"{mode}.main-path.expected.cbor").is_file()
    ]
    if missing:
        print(f"no CNR1: no expected main-path record for {', '.join(missing)}")
        return 1
    chosen.output.mkdir(parents=True, exist_ok=True)
    passed = True
    for client in chosen.client or CLIENTS:
        pos = chosen.pos if client == "web" else None
        implementation = client_identity.identity(client, pos, root)
        review = client_identity.review_of(client, implementation["source_digest"], root)
        if review is None:
            print(f"{client}: {NOT_REVIEWED}")
            continue
        for mode in MODES:
            request = {
                "client": client,
                "mode": mode,
                "contract": str(root / client_identity.CONTRACT),
                "cases": str(root / client_identity.CASES),
                "transcripts": str(chosen.transcripts),
                "declaration": str(root / DECLARATION),
                "audit": str(root / AUDIT),
                "reviewer_id": review["reviewer_id"],
                "implementation": implementation,
            }
            passed = made(chosen.program, request, chosen.output) and passed
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
