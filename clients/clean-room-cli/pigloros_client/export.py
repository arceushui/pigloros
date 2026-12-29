"""Save an export to files the person names (README "Client cache").

The one exception to "persist no answer": each member's exact bytes go to
<directory>/<member_index>.cbor. Nothing is written until member 0 has been
checked against repro_manifest.digest.
"""
import os

from . import blake3
from .api import ProblemError
from .errors import ClientError, UsageError, EXIT_BAD_ANSWER, EXIT_UNFINISHED, EXIT_USAGE

MANIFEST_DOMAIN = b"PiglorOS.GatewayExportManifest.v1\0"
# What the contract answers for one member that has lost its bytes.
GONE = ("deleted", "not-found-or-unavailable")


def check_directory(directory):
    """Refuse before any request, so that no file is ever overwritten."""
    try:
        if os.listdir(directory):
            raise UsageError("the export directory must be new or empty")
    except FileNotFoundError:
        return
    except OSError:
        raise UsageError("cannot use the export directory") from None


def save(client, export_id, directory):
    for _ in range(3):
        listing = client.export(export_id)
        manifest = listing["repro_manifest"]
        listed = {m["index"]: m for m in listing["members"] if m["digest"] is not None}
        if manifest is None or 0 not in listed:
            raise ClientError("the export is %s and has no manifest: nothing saved" % listing["state"],
                              EXIT_UNFINISHED)
        fetched, missing = _read(client, export_id, listed)
        # Member 0 is read last, so an erasure between any two reads shows here.
        if (blake3.hexdigest(MANIFEST_DOMAIN + fetched[0]) == manifest["digest"]
                and all(len(data) == listed[i]["byte_size"] for i, data in fetched.items())):
            _write(directory, fetched)
            return {"export_id": export_id, "directory": directory,
                    "files": ["%d.cbor" % i for i in sorted(fetched)],
                    "missing": sorted(missing), "replay_claim": listing["replay_claim"],
                    "without_bytes": [m["index"] for m in listing["members"] if m["digest"] is None],
                    "external_copy_disclosure": listing["external_copy_disclosure"]}
    raise ClientError("the members did not match the manifest three times over: nothing saved",
                      EXIT_BAD_ANSWER)


def _read(client, export_id, listed):
    fetched, missing = {}, []
    for index in sorted(listed, key=lambda i: (i == 0, i)):
        try:
            fetched[index] = client.call("getExportMember",
                                         {"export_id": export_id, "member_index": index}).data
        except ProblemError as e:
            if index == 0 or e.code not in GONE:
                raise
            missing.append(index)
    return fetched, missing


def _write(directory, fetched):
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        for index, data in sorted(fetched.items()):
            path = os.path.join(directory, "%d.cbor" % index)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
                handle.write(data)
    except OSError as e:
        raise ClientError("cannot write the export (%s); what is in the directory is incomplete"
                          % e.strerror, EXIT_USAGE) from None


def notes(report):
    out = ["This saved export is an external copy: an erasure cannot recall it.",
           "Member 0 matches the manifest digest; the other members' digests were not checked."]
    if report["without_bytes"]:
        out.append("Members %s have no bytes (erased or unavailable) and are not in the save"
                   % ", ".join(map(str, report["without_bytes"])))
    if report["missing"]:
        out.append("INCOMPLETE: members %s are listed but have no bytes now"
                   % ", ".join(map(str, report["missing"])))
    return out
