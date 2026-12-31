"""Save an export to files the person names (README "Client cache").

The one exception to "persist no answer": <directory>/signature.json holds the
manifest_signature, and <directory>/members/<member_index>.cbor each member's
exact bytes. Nothing is written until member 0 has been checked against
repro_manifest.digest and every other member against its listed digest
(README "Subject exports", "Members").
"""
import json
import os
import stat

from . import blake3, files
from .api import ProblemError
from .errors import ClientError, UsageError, EXIT_BAD_ANSWER, EXIT_UNFINISHED, EXIT_USAGE

MANIFEST_DOMAIN = b"PiglorOS.GatewayExportManifest.v2\0"
MEMBER_DOMAIN = b"PiglorOS.GatewayExportMember.v1\0"
# What the contract answers for one member that has lost its bytes.
GONE = ("deleted", "not-found-or-unavailable")


def check_directory(directory):
    """Refuse before any request: nothing overwritten, nothing written where others look."""
    try:
        directory = files.plain(directory)
        files.check(os.lstat(directory), stat.S_ISDIR, 0o077)
        if os.listdir(directory):
            raise UsageError("the export directory must be new or empty")
    except FileNotFoundError:
        return
    except files.Unsafe as e:
        raise UsageError("not using the export directory: %s" % e) from None
    except OSError:
        raise UsageError("cannot use the export directory") from None


def _matches(data, member, domain, digest):
    return len(data) == member["byte_size"] and blake3.hexdigest(domain + data) == digest


def save(client, export_id, directory):
    for _ in range(3):
        listing = client.export(export_id)
        manifest = listing["repro_manifest"]
        listed = {m["index"]: m for m in listing["members"] if m["digest"] is not None}
        if manifest is None or 0 not in listed:
            raise ClientError("the export is %s and has no manifest: nothing saved" % listing["state"],
                              EXIT_UNFINISHED)
        signature = listing.get("manifest_signature")
        if (signature is not None) != (manifest["signature"] == "signed"):
            raise ClientError("the export says its manifest is %s but %s a signature: nothing saved"
                              % (manifest["signature"], "sends" if signature else "lacks"), EXIT_BAD_ANSWER)
        fetched, missing = _read(client, export_id, listed)
        # Member 0 is read last, so an erasure between any two reads shows here.
        wrong = [i for i, data in sorted(fetched.items()) if not _matches(
            data, listed[i], MEMBER_DOMAIN if i else MANIFEST_DOMAIN,
            listed[i]["digest"] if i else manifest["digest"])]
        if not wrong:
            _write(directory, fetched, signature)
            return {"export_id": export_id, "directory": directory,
                    "files": ["members/%d.cbor" % i for i in sorted(fetched)]
                    + (["signature.json"] if signature else []),
                    "signature": manifest["signature"],
                    "missing": sorted(missing), "replay_claim": listing["replay_claim"],
                    "without_bytes": [m["index"] for m in listing["members"] if m["digest"] is None],
                    "external_copy_disclosure": listing["external_copy_disclosure"]}
    raise ClientError("members %s did not match their digest or size three times over: nothing saved"
                      % ", ".join(map(str, wrong)), EXIT_BAD_ANSWER)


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


def _create(folder, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _open_folder(name, parent=None):
    """Open a directory, not a link to one, and check what was opened."""
    folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        files.check(os.fstat(folder), stat.S_ISDIR, 0o077)
    except BaseException:
        os.close(folder)
        raise
    return folder


def _write(directory, fetched, signature):
    opened = []
    try:
        directory = files.plain(directory)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        opened.append(_open_folder(directory))
        os.mkdir("members", 0o700, dir_fd=opened[0])
        opened.append(_open_folder("members", opened[0]))
        for index, data in sorted(fetched.items()):
            _create(opened[1], "%d.cbor" % index, data)
        if signature:
            _create(opened[0], "signature.json", (json.dumps(signature) + "\n").encode("ascii"))
    except files.Unsafe as e:
        raise ClientError("not writing the export: the directory changed: %s" % e, EXIT_USAGE) from None
    except OSError as e:
        raise ClientError("cannot write the export (%s); what is in the directory is incomplete"
                          % e.strerror, EXIT_USAGE) from None
    finally:
        for folder in opened:
            os.close(folder)


def notes(report):
    out = ["This saved export is an external copy: an erasure cannot recall it.",
           "Every saved member matches its digest: member 0 the manifest's, the others the listed one."]
    if report["signature"] == "signed":
        out.append("signature.json is as the Gateway sent it: this client cannot check an Ed25519 signature.")
    else:
        out.append("UNSIGNED: the Gateway holds no export key, so there is no signature.json and the "
                   "origin of this export cannot be checked.")
    if report["without_bytes"]:
        out.append("Members %s have no bytes (erased or unavailable) and are not in the save"
                   % ", ".join(map(str, report["without_bytes"])))
    if report["missing"]:
        out.append("INCOMPLETE: members %s are listed but have no bytes now"
                   % ", ".join(map(str, report["missing"])))
    return out
