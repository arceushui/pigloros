#!/usr/bin/env python3
"""Print one client's conformance declaration with the identity digests of this tree.

    client_identity.py command-line
    client_identity.py web --pos target/release/pos

A declaration says that a client was reviewed only when `reviews.json` of the client cases records
a review of the client's source digest over the case files and the recording files that are there
now: what shapes the expected records and the transcripts, such as the test program that keeps
them. Any change to one of them makes it unreviewed again.

The digests are computed when asked, so they name the files that are there now. Each is BLAKE3
over a domain tag, a zero byte and then either the framed files (the source and binary
digests) or compact JSON with sorted keys (the build digest). A framed file is its path
length as four big-endian bytes, its repository path, and the BLAKE3 of its content, in the
order of the path bytes.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import generate_pmf1_golden_vectors as golden  # noqa: E402

ROOT = HERE.parent
CONTRACT = "contracts/gateway/v1/openapi.json"
COMMAND_LINE = "clients/clean-room-cli"
WEB = "deploy/web/client"
CASES = "fixtures/client-conformance"
REVIEWS = f"{CASES}/reviews.json"
# The recording files, reviewed beside the case files and the client under review: the test
# program that drives both clients and writes the main path's expected records, the host it sets
# up, the shape it confines them in, the contract it answers from, the manifest that says what
# both are granted, and a test vector. The Gateway and other product code are not among them.
RECORDING = [
    "apps/piglor-gateway/src/test_composition.rs",
    "apps/piglor-gateway/src/test_composition",
    "apps/piglor-gateway/tests/data/air_gapped_closure",
    "apps/pos-cli/tests/web_browser.rs",
    "apps/pos-cli/tests/web_client",
    "apps/pos-gateway-conformance-adapter/src/subject/grant_fixture.rs",
    "contracts/gateway/v1",
    "crates/pos-local-erasure-loader/tests/support/signing.rs",
    "crates/pos-reference/tests/vectors/client_transcript/recorded.json",
    "deploy/web/client/manifest.json",
    "scripts/air-gapped-namespace.sh",
    "scripts/air_gapped_seccomp_exec.py",
]
# The files of the command-line client's program: no tests and no provenance.
PROGRAM = ["pigloros.py", "pigloros_client"]
PYTHON = {"python": "3.12", "start": ["python3", "-I", "pigloros.py"]}
POS_BUILD_INPUTS = ["Cargo.lock", "rust-toolchain.toml"]
SOURCE_DOMAIN = b"PiglorOS.ClientSource.v1\x00"
BUILD_DOMAIN = b"PiglorOS.ClientBuild.v1\x00"
BINARY_DOMAIN = b"PiglorOS.ClientBinary.v1\x00"


def case_files_digest(root: Path) -> str:
    """The BLAKE3 of the framed case files and recording files, without the record of the
    reviews."""
    files = program_files(root, ".", [CASES, *RECORDING])
    return golden.blake3(
        files_framing(root, [each for each in files if each != root / REVIEWS])
    ).hex()


def review_of(client: str, source_digest: str, root: Path) -> dict | None:
    """The recorded review of `client` at `source_digest` over the present case and recording
    files."""
    recorded = json.loads((root / REVIEWS).read_bytes())["reviews"]
    cases = case_files_digest(root)
    for review in recorded:
        if review["cases_digest"] == cases and review["clients"].get(client) == source_digest:
            return review
    return None


def declaration(client: str, source_digest: str, root: Path) -> dict:
    """What is true of `client` whatever its files hold, and who reviewed these files."""
    other = {"command-line": "web", "web": "command-line"}[client]
    review = review_of(client, source_digest, root)
    if review is None:
        state = {"state": "not yet reviewed", "reviewer": None}
        report = "not issued: no reviewer who wrote neither client has reviewed it"
    else:
        state = {"state": "reviewed", "reviewer": review["reviewer"], "date": review["date"]}
        report = "not issued: a CNR1 over the test corpus is engineering evidence"
    return {
        "format": "pigloros.client-declaration.v1",
        "client": client,
        "subject_adapter": "exported-artifact",
        "authorship": "written by Claude models",
        "shares_authorship_with": other,
        "technically_independent": True,
        "organisationally_independent": False,
        "review": state,
        "report": report,
    }


def program_files(root: Path, folder: str, entries: list[str]) -> list[Path]:
    """The files under `entries` of `folder`, without Python's caches. An entry that is not there
    is an error, not an empty one."""
    found = []
    for entry in entries:
        start = root / folder / entry
        if not start.exists():
            raise FileNotFoundError(start)
        found.extend([start] if start.is_file() else start.rglob("*"))
    return [each for each in found if each.is_file() and "__pycache__" not in each.parts]


def framed(path: str, digest: bytes) -> bytes:
    name = path.encode("utf-8")
    return len(name).to_bytes(4, "big") + name + digest


def files_framing(root: Path, files: list[Path]) -> bytes:
    named = sorted((each.relative_to(root).as_posix().encode(), each) for each in files)
    return b"".join(
        framed(name.decode(), golden.blake3(path.read_bytes())) for name, path in named
    )


def program_digest(path: Path) -> bytes:
    """The BLAKE3 of a built program, which is too large to hash in Python."""
    out = subprocess.run(
        ["b3sum", "--no-names", str(path)], check=True, capture_output=True, text=True
    )
    return bytes.fromhex(out.stdout.strip())


def browser_version(root: Path) -> str:
    """The one browser version that CI pins."""
    workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    versions = set(re.findall(r"chrome-version: (\S+)", workflow))
    if len(versions) != 1:
        raise SystemExit(f"CI pins {len(versions)} browser versions, not one")
    return versions.pop()


def build_inputs(client: str, root: Path) -> dict:
    if client == "command-line":
        return PYTHON
    inputs = {name: golden.blake3((root / name).read_bytes()).hex() for name in POS_BUILD_INPUTS}
    return {"browser": browser_version(root), "pos_inputs": inputs}


def identity(client: str, pos: Path | None, root: Path = ROOT) -> dict:
    """The `ImplementationIdentityV1` members of `client`."""
    if (client == "web") != (pos is not None):
        raise SystemExit("--pos names the built program, for the web client only")
    command_line = client == "command-line"
    folder, entries = (COMMAND_LINE, PROGRAM) if command_line else (WEB, ["."])
    framing = files_framing(root, program_files(root, folder, entries))
    ran = framing if pos is None else framing + framed("pos", program_digest(pos))
    build = json.dumps(build_inputs(client, root), sort_keys=True, separators=(",", ":"))
    return {
        "implementation_id": "pigloros-clean-room-cli" if command_line else "pigloros-web-client",
        "source_digest": golden.blake3(SOURCE_DOMAIN + framing).hex(),
        "build_digest": golden.blake3(BUILD_DOMAIN + build.encode()).hex(),
        "binary_digest": golden.blake3(BINARY_DOMAIN + ran).hex(),
        "public_contract_digest": golden.blake3((root / CONTRACT).read_bytes()).hex(),
        "organization_id": None,
    }


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=["command-line", "web"])
    parser.add_argument("--pos", type=Path, help="the built `pos` program that serves the web client")
    chosen = parser.parse_args(arguments)
    found = identity(chosen.client, chosen.pos)
    declared = declaration(chosen.client, found["source_digest"], ROOT)
    print(json.dumps({**declared, "implementation": found}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
