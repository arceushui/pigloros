#!/usr/bin/env python3
"""Assemble the conformance report of one client in one mode.

The results come from the transcripts that the tests of the clients keep: each one is judged
again by the offline checker, and its outcome is compared with the expected bytes of its case.
A case without a transcript is reported as not executed. The report is not a `CNR1` and is not
issued; it says why.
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
import generate_pmf1_golden_vectors as golden  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CASES = client_identity.CASES
NOT_A_CNR1 = (
    "This file gives the result of each case. The CNR1 of the client and mode groups the cases "
    "into the seven fixture families; it is made only while a recorded review covers the "
    "client, case and recording files, and then stands beside this file."
)
AIR_GAPPED = "An Air-Gapped result is engineering evidence only."
# What the exit codes of the offline checker say.
VERDICTS = {1: "fail", 2: "non-executed"}


def judged(judge: Path, root: Path, case: str, transcript: Path, expected: Path) -> dict:
    """What the offline checker says of one kept transcript."""
    with tempfile.TemporaryDirectory() as folder:
        outcome = Path(folder) / "outcome.cbor"
        rules = root / CASES / case / "rules.json"
        command = [judge, root / client_identity.CONTRACT, rules, transcript, outcome]
        ran = subprocess.run(command, capture_output=True, text=True)
        if ran.returncode in VERDICTS:
            return {"result": VERDICTS[ran.returncode], "checker": ran.stdout.strip()}
        if ran.returncode != 0:
            raise SystemExit(f"the checker could not run: {ran.stdout.strip()}")
        found = outcome.read_bytes()
    result = "pass" if found == expected.read_bytes() else "fail"
    return {"result": result, "outcome_digest": golden.blake3(found).hex()}


def results(client: str, mode: str, transcripts: Path, judge: Path, root: Path) -> list:
    """One entry for each case of the case file."""
    declared = json.loads((root / CASES / "cases.json").read_bytes())["cases"]
    entries = []
    for case in declared:
        name = case["id"]
        entry = {"id": name, "peer": case["peer"]}
        if "stand_in_reason" in case:
            entry["stand_in_reason"] = case["stand_in_reason"]
        transcript = transcripts / f"{client}.{mode}.{name}.transcript.json"
        expected = root / CASES / name / "outcome.cbor"
        if name == "main-path":
            expected = transcripts / f"{mode}.main-path.expected.cbor"
        if client not in case["clients"]:
            entry |= {"result": "not-met", "reason": case["not_met"][client]}
        elif transcript.is_file():
            entry |= judged(judge, root, name, transcript, expected)
        else:
            entry |= {"result": "non-executed", "reason": "no transcript was kept"}
        entries.append(entry)
    return entries


def report(
    client: str, mode: str, pos: Path | None, transcripts: Path, judge: Path, root: Path = ROOT
) -> dict:
    """The report of `client` in `mode`."""
    limitations = json.loads((root / CASES / "cases.json").read_bytes())["limitations"]
    if mode == "air-gapped":
        limitations = [*limitations, AIR_GAPPED]
    implementation = client_identity.identity(client, pos, root)
    return {
        **client_identity.declaration(client, implementation["source_digest"], root),
        "format": "pigloros.client-report.v1",
        "implementation": implementation,
        "mode": mode,
        "not_a_cnr1": NOT_A_CNR1,
        "cases": results(client, mode, transcripts, judge, root),
        "limitations": limitations,
    }


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=["command-line", "web"])
    parser.add_argument("mode", choices=["local", "air-gapped"])
    parser.add_argument("--pos", type=Path, help="the built `pos` program, for the web client")
    parser.add_argument("--transcripts", type=Path, required=True, help="the kept transcripts")
    parser.add_argument("--judge", type=Path, required=True, help="`pos-reference-transcript`")
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="fail unless each case that the client meets passed",
    )
    chosen = parser.parse_args(arguments)
    found = report(
        chosen.client, chosen.mode, chosen.pos, chosen.transcripts, chosen.judge, root
    )
    print(json.dumps(found, indent=1))
    passed = all(case["result"] in ("pass", "not-met") for case in found["cases"])
    return 1 if chosen.require_pass and not passed else 0


if __name__ == "__main__":
    sys.exit(main())
