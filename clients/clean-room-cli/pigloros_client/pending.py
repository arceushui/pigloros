"""The person's own unsettled requests, so a retry reuses key and body.

README "Client cache": a client may keep these, and drops them after an erasure.
They hold what the person sent. They never hold a credential or an answer.
"""
import hashlib
import json
import os
import tempfile
import time

from .errors import ClientError, EXIT_USAGE


class Pending:
    def __init__(self, directory):
        self.directory = os.path.join(directory, "pending")

    def _path(self, entry):
        ident = "\0".join([entry["base"], entry["actor"] or "", entry["key"]])
        return os.path.join(self.directory, hashlib.sha256(ident.encode("utf-8")).hexdigest() + ".json")

    def entries(self):
        try:
            names = sorted(os.listdir(self.directory))
        except FileNotFoundError:
            return []
        out = []
        for name in names:
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.directory, name), encoding="utf-8") as handle:
                    entry = json.load(handle)
                if all(k in entry for k in ("base", "actor", "key", "op", "path", "body", "created")):
                    out.append(entry)
            except (OSError, ValueError):
                continue
        return out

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
        self._write(entry)
        return entry

    def _write(self, entry):
        try:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            fd, temp = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(entry, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self._path(entry))
        except OSError as e:
            # Without the record a lost answer could lead to a second commit.
            raise ClientError("cannot record the request in the state directory, "
                              "so it was not sent: %s" % e.strerror, EXIT_USAGE) from None

    def drop(self, entry):
        try:
            os.remove(self._path(entry))
        except FileNotFoundError:
            pass

    def drop_all(self):
        """README "Client cache": the drop takes every unsettled request held."""
        count = 0
        for e in self.entries():
            self.drop(e)
            count += 1
        return count
