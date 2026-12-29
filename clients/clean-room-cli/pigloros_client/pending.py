"""The person's own unsettled requests, so a retry reuses key and body.

README "Client cache": a client may keep these, and drops them after an erasure.
They hold what the person sent. They never hold a credential or an answer.
"""
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time

from . import files
from .errors import ClientError, safe_text, EXIT_USAGE

FIELDS = {"base": str, "actor": str, "key": str, "op": str, "path": str, "body": str, "created": int}
MAX_ENTRY_BYTES = 3 * 1048576  # a 1 MiB body, escaped once more
KEY = re.compile(r"[!-~]{1,128}\Z")


def checksum(entry):
    """Shows that a record is as the client wrote it. Not a defence against a forger."""
    text = json.dumps([entry[name] for name in FIELDS], ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


class Pending:
    def __init__(self, directory):
        self.state = directory
        self.directory = os.path.join(directory, "pending")
        self._warned = set()

    def _path(self, entry):
        ident = "\0".join([entry["base"], entry["actor"] or "", entry["key"]])
        return os.path.join(self.directory, hashlib.sha256(ident.encode("utf-8", "replace")).hexdigest() + ".json")

    def check(self):
        """Refuse a state directory that is a link, not ours, or that others can write."""
        try:
            self.state = files.plain(self.state)
            self.directory = os.path.join(self.state, "pending")
            files.check(os.lstat(self.state), stat.S_ISDIR, 0o022)
        except FileNotFoundError:
            return
        except files.Unsafe as e:
            raise ClientError("not using the state directory: %s" % e, EXIT_USAGE) from None
        except OSError as e:
            raise ClientError("cannot use the state directory: %s" % e.strerror, EXIT_USAGE) from None

    def _make(self, directory):
        # One at a time: makedirs gives only the last directory the mode asked for.
        os.makedirs(self.state, mode=0o700, exist_ok=True)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.check()

    def _names(self):
        self.check()
        try:
            files.check(os.lstat(self.directory), stat.S_ISDIR, 0o022)
            return sorted(os.listdir(self.directory))
        except FileNotFoundError:
            return []
        except files.Unsafe as e:
            raise ClientError("not using the pending folder in the state directory: %s" % e, EXIT_USAGE) from None
        except OSError as e:
            raise ClientError("cannot read the state directory: %s" % e.strerror, EXIT_USAGE) from None

    def _load(self, name):
        """(entry or None, what is wrong with it or None)."""
        path = os.path.join(self.directory, name)
        entry = None
        try:
            entry = json.loads(files.read_own(path, MAX_ENTRY_BYTES).decode("utf-8"))
            if not (isinstance(entry, dict)
                    and all(type(entry.get(k)) is kind for k, kind in FIELDS.items())
                    and KEY.match(entry["key"]) and entry["body"].isascii()
                    and isinstance(json.loads(entry["body"]), dict)):
                return None, "it does not hold a request"
        except files.Unsafe as e:
            return None, str(e)
        except (OSError, ValueError, RecursionError):
            return None, "it cannot be read as a request"
        if self._path(entry) != path:
            return entry, "its key, actor or Gateway was changed"
        if "check" in entry and entry["check"] != checksum(entry):
            return entry, "it was changed after the client wrote it"
        return entry, None

    def scan(self):
        """(usable entries, [(file name, entry or None, reason)] for the rest)."""
        good, bad = [], []
        for name in self._names():
            if not name.endswith(".json"):
                continue
            entry, wrong = self._load(name)
            if wrong:
                bad.append((name, entry, wrong))
                if name not in self._warned:
                    self._warned.add(name)
                    print("warning: not using pending record %s: %s (see 'pending list')"
                          % (safe_text(name, 80), wrong), file=sys.stderr)
            else:
                good.append(entry)
        return good, bad

    def entries(self):
        return self.scan()[0]

    def refuse_doubtful(self):
        """Send no keyed request while a record cannot be trusted.

        It may be this very request, and a new key would commit it twice. Its
        content cannot say that it is not: it is unreadable or was changed.
        """
        for name, _, wrong in self.scan()[1]:
            name = safe_text(name, 80)
            raise ClientError("not sent: pending record %s cannot be used (%s) and may be this request. "
                              "Check whether it committed, then 'pending drop %s'."
                              % (name, wrong, name), EXIT_USAGE)

    def find_same(self, base, actor, op, path, body):
        for e in self.entries():
            if (e["base"], e["actor"], e["op"], e["path"], e["body"]) == (base, actor, op, path, body):
                return e
        return None

    def find_key(self, base, actor, key):
        for e in self.entries():
            if (e["base"], e["actor"], e["key"]) == (base, actor, key):
                return e
        return None

    def save(self, base, actor, key, op, path, body):
        entry = {"base": base, "actor": actor, "key": key, "op": op, "path": path,
                 "body": body, "created": int(time.time())}
        old = self.find_key(base, actor, key)
        if old and (old["op"], old["path"], old["body"]) == (op, path, body):
            return old
        if old:
            raise ClientError("this Idempotency-Key belongs to a different unsettled request "
                              "(see 'pending list')", EXIT_USAGE)
        entry["check"] = checksum(entry)
        try:
            self._make(self.directory)
            self._names()  # the folder itself must be trustworthy
            self._write(self._path(entry), entry)
        except OSError as e:
            # Without the record a lost answer could lead to a second commit.
            raise ClientError("cannot record the request in the state directory, "
                              "so it was not sent: %s" % e.strerror, EXIT_USAGE) from None
        return entry

    def _write(self, path, value):
        fd, temp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(value, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            if os.path.lexists(temp):
                os.remove(temp)

    def remove(self, name):
        try:
            os.remove(os.path.join(self.directory, name))
        except FileNotFoundError:
            pass
        except OSError as e:
            raise ClientError("cannot remove %s from the pending folder: %s"
                              % (safe_text(name, 80), e.strerror), EXIT_USAGE) from None

    def drop(self, entry):
        self.remove(os.path.basename(self._path(entry)))

    def drop_all(self):
        """README "Client cache": the drop takes every unsettled request held.

        Damaged records and half-written files hold requests too. A link is
        removed, never its target.
        """
        count = 0
        for name in self._names():
            if name.endswith((".json", ".tmp")):
                try:
                    self.remove(name)
                    count += 1
                except ClientError as e:
                    print("warning: %s" % e, file=sys.stderr)
        return count

    # ----- the last redaction_generation seen ----------------------------------
    def rose(self, base, generation):
        """Whether it rose above the value last seen from this Gateway; remembers it.

        One number per Gateway, so that a rise between two runs is noticed. The
        caller drops first and then confirms with remember().
        """
        last = self._seen().get(base)
        return type(last) is int and generation > last

    def _seen(self):
        try:
            seen = json.loads(files.read_own(os.path.join(self.state, "seen.json"), 65536))
            return seen if isinstance(seen, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError, files.Unsafe):
            print("warning: cannot use seen.json in the state directory; an erasure since the last "
                  "run may go unnoticed", file=sys.stderr)
            return {}

    def remember(self, base, generation):
        seen = self._seen()
        if seen.get(base) == generation:
            return
        seen[base] = generation
        try:
            self._make(self.state)
            self._write(os.path.join(self.state, "seen.json"), seen)
        except OSError as e:
            print("warning: cannot write to the state directory: %s" % e.strerror, file=sys.stderr)
