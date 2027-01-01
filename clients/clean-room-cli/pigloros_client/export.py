"""Save an export to files the person names (README "Client cache").

The one exception to "persist no answer": <directory>/signature.json holds the
manifest_signature, and <directory>/members/<member_index>.cbor each member's
exact bytes. Nothing is written until member 0 has been checked against
repro_manifest.digest and every other member against its listed digest
(README "Subject exports", "Members").

A large history is a series of volumes. A saved series is one such folder per
volume, <directory>/volume-NNNN, and <directory>/volumes.json, which holds only
ids and marks (README "Client cache" lets a client keep those): among the marks,
the size and SHA-256 of each saved file, so that a later run can tell whether the
copy is still whole, also after an erasure. Nothing saved is ever overwritten, and
an older folder is removed only if the new one has every file of it, byte for byte.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile

from . import blake3, files
from .api import ProblemError
from .report import NOT_IN_EXPORT
from .errors import ClientError, UsageError, EXIT_BAD_ANSWER, EXIT_UNFINISHED, EXIT_USAGE

MANIFEST_DOMAIN = b"PiglorOS.GatewayExportManifest.v3\0"
MEMBER_DOMAIN = b"PiglorOS.GatewayExportMember.v1\0"
# What the contract answers for one member that has lost its bytes.
GONE = ("deleted", "not-found-or-unavailable")
# README "Client cache": for a series, these statuses mean "try again".
AGAIN = (429, 503, 504)
MORE_TRIES = 5
DEFAULT_INCLUDE = ("events", "revisions", "ensemble")  # every class, which is not all the data (NOT_IN_EXPORT)
MAX_SAVED_FILE = 8388608  # export_member_bytes
MAX_VOLUMES = 100000  # the contract sets none; this only ends a loop a broken server could feed
VOLUME_FOLDER = re.compile(r"volume-[0-9]{4,6}(\.old-[0-9]{1,6})?\Z")
SAVED_NAME = re.compile(r"(members/[0-9]{1,4}\.cbor|signature\.json)\Z")
SIGNATURE = "signature.json"
INDEX = "volumes.json"
PARTIAL = ".partial-"


def check_directory(directory, series=False):
    """Refuse before any request: nothing overwritten, nothing written where others look.

    For a series the directory may also hold an earlier, unfinished save of one.
    """
    try:
        directory = files.plain(directory)
        files.check(os.lstat(directory), stat.S_ISDIR, 0o077)
        names = os.listdir(directory)
        if series:
            others = [n for n in names if not n.startswith(PARTIAL)]
            # Without volumes.json no volume was ever put in place, but a run may have set aside
            # what an earlier, cut-off run left (volume-NNNN.old-N).
            known = all(n == INDEX or (VOLUME_FOLDER.match(n) and (INDEX in others or ".old-" in n))
                        for n in others)
            if not known:
                raise UsageError("the export directory must be new, empty, or hold an earlier save of "
                                 "this series")
        elif names:
            raise UsageError("the export directory must be new or empty")
    except FileNotFoundError:
        return
    except files.Unsafe as e:
        raise UsageError("not using the export directory: %s" % e) from None
    except OSError:
        raise UsageError("cannot use the export directory") from None


def patient(client, action):
    """Make a call of a series again while the Gateway says it is only busy or slow.

    The client's own retries come first. A keyed request keeps its key, so making
    the next volume again cannot make two.
    """
    for number in range(MORE_TRIES + 1):
        try:
            return action()
        except ProblemError as e:
            wait = e.retry_after
            if (number == MORE_TRIES or e.status not in AGAIN or not e.retryable
                    or (wait is not None and wait > client.max_wait)):
                raise
            if wait is None:
                wait = min(2 ** number, 30, max(client.max_wait, 0))
            print("the export is busy or slow; trying again in %ss" % wait, file=sys.stderr)
            client.sleep(wait)


def read(client, export_id):
    return patient(client, lambda: client.export(export_id))


def series_of(listing):
    """Every served Export has the block; without it nobody can say the data is all there."""
    series = listing.get("series")
    if series is None:
        raise ClientError("the export does not say its place in a series, so volumes may be missing",
                          EXIT_BAD_ANSWER)
    return series


def first_volume(client, listing):
    series = series_of(listing)
    if series["volume"] == 1:
        return listing
    first = read(client, series["series_id"])
    if (series_of(first)["volume"], series_of(first)["series_id"]) != (1, series["series_id"]):
        raise ClientError("the series does not start where it says", EXIT_BAD_ANSWER)
    return first


def next_volume(client, listing, key=None):
    """The Export of the following volume, making it first if need be; None after the last."""
    series = series_of(listing)
    if not series["more"]:
        return None
    if series["volume"] >= MAX_VOLUMES:
        raise ClientError("the series does not end", EXIT_BAD_ANSWER)
    following = series["next_export_id"] or _make(client, listing, key or "cli-next-" + listing["id"])
    volume = read(client, following)
    found = series_of(volume)
    if (found["series_id"], found["volume"], sorted(volume["include"])) != (
            series["series_id"], series["volume"] + 1, sorted(listing["include"])):
        raise ClientError("the next volume does not follow this one", EXIT_BAD_ANSWER)
    return volume


def _make(client, listing, key):
    body = {"schema_version": 1, "include": listing["include"], "external_copy_acknowledged": True,
            "continue_from": listing["id"]}
    try:
        return patient(client, lambda: client.call("createExport", body=body, default_key=key)).data["request_id"]
    except ProblemError as e:
        if e.code != "idempotency-conflict":
            raise
        # Another request made the next volume first; the predecessor names it.
        made = series_of(read(client, listing["id"]))["next_export_id"]
        if made is None:
            raise
        return made


def _matches(data, member, domain, digest):
    return len(data) == member["byte_size"] and blake3.hexdigest(domain + data) == digest


def _fetch(client, export_id, listing=None):
    """(listing, members by index, unreadable indexes, signature), every digest checked."""
    for _ in range(3):
        listing = listing or read(client, export_id)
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
            return listing, fetched, missing, signature
        listing = None
    raise ClientError("members %s did not match their digest or size three times over: nothing saved"
                      % ", ".join(map(str, wrong)), EXIT_BAD_ANSWER)


def _summary(listing):
    series = series_of(listing)
    return {"export_id": listing["id"], "volume": series["volume"],
            "signature": listing["repro_manifest"]["signature"] if listing["repro_manifest"] else None,
            "replay_claim": listing["replay_claim"],
            "without_bytes": [m["index"] for m in listing["members"] if m["digest"] is None]}


def save(client, export_id, directory):
    """One export, which is one volume."""
    listing, fetched, missing, signature = _fetch(client, export_id)
    series = series_of(listing)
    check_directory(directory)
    _write(directory, fetched, signature)
    return dict(_summary(listing), directory=directory, series=series,
                whole_series=series["volume"] == 1 and not series["more"],
                files=["members/%d.cbor" % i for i in sorted(fetched)]
                + (["signature.json"] if signature else []),
                missing=sorted(missing),
                external_copy_disclosure=listing["external_copy_disclosure"])


def save_series(client, export_id, directory):
    """Every volume, making those that are not made yet.

    Goes on where an earlier run stopped: volumes saved before are checked file by
    file, and those that are damaged or incomplete are fetched again.
    """
    check_directory(directory, series=True)
    directory = files.plain(directory)
    listing = first_volume(client, read(client, export_id))
    series_id = series_of(listing)["series_id"]
    index = _read_index(directory)
    if index and index["series_id"] != series_id:
        raise UsageError("the export directory holds another series")
    done = {v["volume"]: v for v in index["volumes"]} if index else {}
    volumes, reached_end = [], False
    try:
        while listing is not None:
            volumes.append(_save_volume(client, listing, directory, series_id, done))
            listing = next_volume(client, listing)
        reached_end = True
        complete = all(v["complete"] for v in volumes)
        _write_index(directory, series_id, done, complete)
    except (ClientError, OSError) as e:
        where = ("every volume is in the directory, but volumes.json could not be written" if reached_end
                 else "%d volume(s) were dealt with" % len(volumes))
        print("the saved series is INCOMPLETE: %s. Run the same command again to go on." % where,
              file=sys.stderr)
        if isinstance(e, OSError):
            raise ClientError("cannot write the series (%s)" % e.strerror, EXIT_USAGE) from None
        raise
    return {"series_id": series_id, "directory": directory, "complete": complete, "volumes": volumes,
            "external_copy_disclosure": "copies-outside-pigloros-cannot-be-recalled"}


def _save_volume(client, listing, directory, series_id, done):
    """Make sure one volume is in the directory; returns its line of the report."""
    number = series_of(listing)["volume"]
    folder = "volume-%04d" % number
    path = os.path.join(directory, folder)
    entry = done.get(number)
    if entry and entry["export_id"] != listing["id"]:
        raise UsageError("%s in the export directory is not this volume" % folder)
    there = os.path.lexists(path)
    if there and not entry:
        raise UsageError("%s in the export directory is not this volume" % folder)
    held, good, damaged = set(), set(), False
    if there:
        held, good, damaged = _inspect(path, entry)
    elif entry:
        held, damaged = set(entry["files"]), True  # the whole folder is gone

    def report(missing, replaced=False):
        current = done[number]
        saved = set(current["files"])
        return dict(_summary(listing), folder=folder, missing=missing, lost=current.get("lost", []),
                    complete=current["complete"], earlier=current.get("earlier"), replaced=replaced,
                    without_bytes=[m["index"] for m in listing["members"]
                                   if m["digest"] is None and _name(m["index"]) not in saved])

    if there and not damaged and entry["complete"]:
        print("volume %d: saved before, and its files are intact" % number, file=sys.stderr)
        return report([])
    if damaged:
        print("volume %d: saved files are damaged or missing; fetching the volume again" % number,
              file=sys.stderr)
        entry["complete"] = False
        _write_index(directory, series_id, done, False)
    elif there:
        print("volume %d: saved incomplete before; fetching it again" % number, file=sys.stderr)

    try:
        _, fetched, missing, signature = _fetch(client, listing["id"], listing)
    except ClientError as e:
        if not entry or e.exit_code != EXIT_UNFINISHED:
            raise
        # Nothing to fetch any more: keep what is there and go on to the other volumes.
        print("volume %d: %s" % (number, e), file=sys.stderr)
        entry["complete"] = False
        entry["lost"] = sorted({_number(n) for n in held - good if n != SIGNATURE} | set(entry.get("lost", [])))
        _write_index(directory, series_id, done, False)
        return report([])
    _prepare(directory)
    # What cut-off runs left is not touched until the new copy is written: writing may fail.
    unfinished = re.compile(re.escape(PARTIAL + folder) + r"(\.[0-9]+)?\Z")
    leftovers = sorted(n for n in os.listdir(directory) if unfinished.match(n))
    partial = os.path.join(directory, next(
        name for name in ["%s%s" % (PARTIAL, folder)] + ["%s%s.%d" % (PARTIAL, folder, n)
                                                          for n in range(1, len(leftovers) + 2)]
        if name not in leftovers))
    marks = _write(partial, fetched, signature)
    lost = sorted(_number(n) for n in (held | {_name(i) for i in (entry or {}).get("lost", [])}) - set(marks)
                  if n != SIGNATURE)
    left = None
    for name in leftovers:  # one may hold the only copy of something
        if _covered(os.path.join(directory, name), partial):
            shutil.rmtree(os.path.join(directory, name))
        else:
            left = _spare(directory, folder)
            os.rename(os.path.join(directory, name), os.path.join(directory, left))
    if there and not damaged and (missing or lost) and _covered(partial, path):
        shutil.rmtree(partial)  # it holds nothing that is not saved already
        entry["lost"] = lost
        if left:
            entry["earlier"] = left
        _write_index(directory, series_id, done, False)
        return report(sorted(missing))
    new = {"volume": number, "export_id": listing["id"], "complete": not missing and not lost,
           "files": marks, "lost": lost}
    aside = _spare(directory, folder) if there else None
    redundant = aside and not damaged and _covered(path, partial)
    earlier = left or (aside if aside and not redundant else (entry or {}).get("earlier"))
    if earlier:
        new["earlier"] = earlier
    done[number] = new
    # The record goes first: cut off here, the next run finds the files wrong and fetches again.
    _write_index(directory, series_id, done, False)
    if aside:
        os.rename(path, os.path.join(directory, aside))
    os.rename(partial, path)
    _sync_folder(directory)
    if redundant:
        shutil.rmtree(os.path.join(directory, aside))
    print("volume %d is saved" % number, file=sys.stderr)
    return report(sorted(missing), replaced=damaged)


def _spare(directory, folder):
    """A name for an older folder that is not taken."""
    return next(name for name in ("%s.old-%d" % (folder, n) for n in range(1, 1000000))
                if not os.path.lexists(os.path.join(directory, name)))


def _covered(old, new):
    """Whether folder new has every file of folder old, with the same bytes."""
    def fail(error):
        raise error

    try:
        files.check(os.lstat(old), stat.S_ISDIR, 0o077)
        for folder, folders, names in os.walk(old, onerror=fail):
            if any(os.path.islink(os.path.join(folder, n)) for n in folders):
                return False
            for name in names:
                path = os.path.join(folder, name)
                other = os.path.join(new, os.path.relpath(path, old))
                if files.read_own(path, MAX_SAVED_FILE) != files.read_own(other, MAX_SAVED_FILE):
                    return False
    except (OSError, files.Unsafe):
        return False
    return True


def _name(index):
    return "members/%d.cbor" % index


def _number(name):
    return int(name[len("members/"):-len(".cbor")])


def _mark(data):
    return [len(data), hashlib.sha256(data).hexdigest()]


def _inspect(path, entry):
    """(files the volume held, those still intact, whether anything is wrong with it)."""
    for folder in (path, os.path.join(path, "members")):
        try:
            files.check(os.lstat(folder), stat.S_ISDIR, 0o077)
        except FileNotFoundError:
            return set(entry["files"]), set(), True
        except files.Unsafe as e:
            raise UsageError("not using %s in the export directory: %s"
                             % (os.path.basename(path), e)) from None
    marks = entry["files"]
    good = set()
    for name, mark in marks.items():
        try:
            if _mark(files.read_own(os.path.join(path, name), MAX_SAVED_FILE)) == mark:
                good.add(name)
        except (OSError, files.Unsafe):
            pass
    return set(marks), good, good != set(marks)


def _prepare(directory):
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.close(_open_folder(directory))
        _sync_folder(os.path.dirname(directory) or ".")
    except files.Unsafe as e:
        raise ClientError("not writing the export: the directory changed: %s" % e, EXIT_USAGE) from None


def _read_index(directory):
    try:
        index = json.loads(files.read_own(os.path.join(directory, INDEX), 16 * 1048576))
        if not (isinstance(index["series_id"], str) and all(_usable(v) for v in index["volumes"])):
            raise ValueError
        return index
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, files.Unsafe):
        raise UsageError("volumes.json in the export directory cannot be used; keep the directory and "
                         "save the series into a new one") from None


def _usable(entry):
    """The names in a record become paths, so each must be one this client writes."""
    earlier = entry.get("earlier")
    return (type(entry["volume"]) is int and isinstance(entry["export_id"], str)
            and type(entry["complete"]) is bool
            and isinstance(entry["files"], dict) and all(SAVED_NAME.match(name) for name in entry["files"])
            and all(type(i) is int and 0 <= i < 10000 for i in entry.get("lost", []))
            and (earlier is None or bool(VOLUME_FOLDER.match(earlier))))


def _write_index(directory, series_id, done, complete):
    value = {"series_id": series_id, "complete": complete, "volumes": [done[n] for n in sorted(done)]}
    fd, temp = tempfile.mkstemp(dir=directory, prefix=PARTIAL)  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            json.dump(value, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, os.path.join(directory, INDEX))
    finally:
        if os.path.lexists(temp):
            os.remove(temp)
    _sync_folder(directory)


def _sync_folder(path):
    """Make the names in a directory survive a power cut."""
    try:
        folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except PermissionError:
        # It may be entered but not listed (another owner's, mode 0711): it cannot be opened to be
        # flushed. Only the folder above the person's own can be like that.
        return
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def _read(client, export_id, listed):
    fetched, missing = {}, []
    for index in sorted(listed, key=lambda i: (i == 0, i)):
        try:
            fetched[index] = patient(client, lambda: client.call(
                "getExportMember", {"export_id": export_id, "member_index": index})).data
        except ProblemError as e:
            if index == 0 or e.code not in GONE:
                raise
            missing.append(index)
    return fetched, missing


def _create(folder, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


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
    """Write one export and flush it to disk; returns the mark of each file.

    All of it or nothing: when writing fails, what this call wrote is removed, so that the
    command can be run again into the same directory.
    """
    opened, marks, new, written = [], {}, False, False
    try:
        directory = files.plain(directory)
        new = not os.path.lexists(directory)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        opened.append(_open_folder(directory))
        os.mkdir("members", 0o700, dir_fd=opened[0])
        opened.append(_open_folder("members", opened[0]))
        for index, data in sorted(fetched.items()):
            _create(opened[1], "%d.cbor" % index, data)
            marks[_name(index)] = _mark(data)
        if signature:
            data = (json.dumps(signature) + "\n").encode("ascii")
            _create(opened[0], SIGNATURE, data)
            marks[SIGNATURE] = _mark(data)
        for folder in reversed(opened):
            os.fsync(folder)
        _sync_folder(os.path.dirname(directory) or ".")
        written = True
    except files.Unsafe as e:
        raise ClientError("not writing the export: the directory changed: %s" % e, EXIT_USAGE) from None
    except OSError as e:
        raise ClientError("cannot write the export (%s)"
                          % e.strerror, EXIT_USAGE) from None
    finally:
        if not written:
            _discard(directory, opened, new)
        for folder in opened:
            os.close(folder)
    return marks


def _discard(directory, opened, new):
    """Remove a half-written export: only what _write itself made."""
    try:
        if len(opened) == 2:  # members/ was made here, in a directory that held nothing
            for name in os.listdir(opened[1]):
                os.unlink(name, dir_fd=opened[1])
            os.rmdir("members", dir_fd=opened[0])
            if SIGNATURE in os.listdir(opened[0]):
                os.unlink(SIGNATURE, dir_fd=opened[0])
        if new and os.path.lexists(directory):  # it may be that it could not be made
            os.rmdir(directory)
    except OSError as e:
        print("could not remove the half-written export in %s (%s)" % (directory, e.strerror),
              file=sys.stderr)


def notes(report):
    volumes = report.get("volumes", [report])
    out = [NOT_IN_EXPORT, "This saved export is an external copy: an erasure cannot recall it.",
           "Every saved member matches its digest: member 0 the manifest's, the others the listed one."]
    if any(v["signature"] == "signed" for v in volumes):
        out.append("signature.json is as the Gateway sent it: this client cannot check an Ed25519 signature.")
    if any(v["signature"] == "unsigned" for v in volumes):
        out.append("UNSIGNED: the Gateway holds no export key, so there is no signature.json and the "
                   "origin of this export cannot be checked.")
    for v in volumes:
        where = "volume %d: " % v["volume"] if "volumes" in report else ""
        if v["without_bytes"]:
            out.append("%sMembers %s have no bytes (erased or unavailable) and are not in the save"
                       % (where, ", ".join(map(str, v["without_bytes"]))))
        lost = v.get("lost", [])
        unread = sorted(set(v["missing"]) - set(lost))
        if unread:
            then = ("Run the same command again later: this volume is fetched again. A member that has "
                    "been erased, or whose consent is withdrawn, cannot be read by any run."
                    if "volumes" in report
                    else "This directory is not filled in later: save again later into a new one.")
            out.append("%sINCOMPLETE: members %s are listed but could not be read. %s"
                       % (where, ", ".join(map(str, unread)), then))
        if lost:
            out.append("%sINCOMPLETE: members %s were saved here before, but that copy is damaged or out "
                       "of date and the Gateway did not give them again.%s Run the same command again "
                       "later; if this stays, they can no longer be read: to save what an export can still "
                       "give, use a new --dir."
                       % (where, ", ".join(map(str, lost)),
                          " What is left of the earlier save is in %s." % v["earlier"]
                          if v.get("earlier") else ""))
        if "volumes" in report and not v["complete"] and not v["missing"] and not lost:
            out.append("%sINCOMPLETE: the saved copy is not whole and the Gateway no longer gives what is "
                       "needed. Keep the folder; to save what an export can still give, use a new --dir." % where)
        if v.get("replaced"):
            out.append("%ssaved files were damaged or missing; the volume has been fetched again.%s"
                       % (where, " The damaged folder is kept as %s." % v["earlier"] if v.get("earlier") else ""))
    if report.get("whole_series") is False:
        out.append("INCOMPLETE: this is ONE VOLUME of a series, not the whole of it. Save every volume with: "
                   "export save %s --series --dir NEW_DIRECTORY" % report["series"]["series_id"])
    return out
