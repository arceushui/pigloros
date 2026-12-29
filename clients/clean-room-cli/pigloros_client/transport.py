"""One HTTP exchange with bounded size and time, plus the optional request log.

No proxies and no redirects: http.client talks to the named host only.
"""
import base64
import http.client
import json
import math
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse

from . import files
from .errors import ClientError, UsageError, EXIT_USAGE

MAX_JSON_BYTES = 1048576       # response_body_bytes
MAX_MEMBER_BYTES = 8388608     # export_member_bytes
MAX_JSON_DEPTH = 64
LOOPBACK_NAMES = ("localhost", "127.0.0.1", "::1")


class TransportError(Exception):
    """No usable answer. sent=False means no byte of the request left."""

    def __init__(self, message, sent):
        super().__init__(message)
        self.sent = sent


class BadBody(Exception):
    pass


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise BadBody("a JSON object repeats a member")
        out[key] = value
    return out


def _float(text):
    number = float(text)
    if not math.isfinite(number):
        raise BadBody("a JSON number is out of range")
    return number


def _constant(_):
    raise BadBody("NaN and Infinity are not JSON")


def _depth_check(data):
    depth, in_string, escaped = 0, False, False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise BadBody("JSON is nested too deeply")
        elif byte in (0x5D, 0x7D):
            depth -= 1


def parse_json(data):
    _depth_check(data)
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_float=_float, parse_constant=_constant)
    except BadBody:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise BadBody("the body is not valid JSON") from None


class Secrets:
    """Strings that must never appear on the terminal or in the log."""

    def __init__(self):
        self._values = set()

    def add(self, value):
        if len(value) < 8:  # replacing something so short would mangle all output
            return
        self._values.add(value)
        self._values.add(json.dumps(value)[1:-1])

    def redact(self, text):
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, "[redacted]")
        return text


class Target:
    def __init__(self, url):
        try:
            parts = urllib.parse.urlsplit(url)
            host = parts.hostname
        except ValueError:
            raise UsageError("the Gateway URL cannot be read; write http://host:port or https://host:port") from None
        try:
            port = parts.port
        except ValueError:
            port = 0
        if port == 0 or parts.netloc.endswith(":"):
            raise UsageError("the Gateway URL has a bad port: give 1 to 65535, or leave the colon out")
        if parts.scheme not in ("http", "https") or not host or not re.fullmatch(r"[a-z0-9._:-]{1,255}", host):
            raise UsageError("the Gateway URL must be http://host:port or https://host:port")
        if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
            raise UsageError("the Gateway URL must hold only scheme, host and port")
        self.scheme, self.host = parts.scheme, host
        self.port = port or (443 if parts.scheme == "https" else 80)
        self.url = "%s://%s:%d" % (self.scheme, "[%s]" % self.host if ":" in self.host else self.host, self.port)

    @property
    def loopback(self):
        """Whether the Gateway is on this computer, under a name its Host check accepts."""
        return self.host in LOOPBACK_NAMES


class Log:
    """JSON lines about requests and answers.

    The contract forbids persisting an answer of a protected operation
    (README "Client cache", rule 2), so bodies are written for public
    operations only.
    """

    def __init__(self, path, secrets):
        self.path = path
        self.secrets = secrets

    def open(self):
        """A descriptor to append to; only a private regular file of ours will do."""
        try:
            return files.open_own(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o077)
        except files.Unsafe as e:
            raise ClientError("not using the log file: %s" % e, EXIT_USAGE) from None
        except OSError as e:
            raise ClientError("cannot write the log file: %s" % e.strerror, EXIT_USAGE) from None

    def check(self):
        """Refuse an unsuitable log before anything is sent."""
        if self.path:
            os.close(self.open())

    def write(self, entry):
        """Never raises: the request has been sent and its outcome must still be reported."""
        if not self.path:
            return
        line = self.secrets.redact(json.dumps(entry, ensure_ascii=True)) + "\n"
        try:
            with os.fdopen(self.open(), "a", encoding="ascii") as handle:
                handle.write(line)
        except (OSError, ClientError) as e:
            why = e.strerror if isinstance(e, OSError) else str(e)
            print("warning: the log is incomplete (%s). %s was sent all the same; its outcome follows."
                  % (why, entry["operation"]), file=sys.stderr)


def redact_path(path):
    """Cursors come out of answers, so they are not logged."""
    split = urllib.parse.urlsplit(path)
    if not split.query:
        return path
    query = [(k, "[cursor]" if "cursor" in k else v)
             for k, v in urllib.parse.parse_qsl(split.query, keep_blank_values=True)]
    return split.path + "?" + urllib.parse.urlencode(query, safe="[]")


def exchange(target, method, path, headers, body, timeout, limit):
    """Return (status, lower-cased headers, body bytes) or raise TransportError/BadBody."""
    deadline = time.monotonic() + timeout
    if target.scheme == "https":
        conn = http.client.HTTPSConnection(target.host, target.port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
    sent = False
    watchdog = None
    try:
        try:
            conn.connect()
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise TransportError("cannot connect: %s" % type(e).__name__, False) from None
        sock = conn.sock

        def abort():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # A socket timeout bounds each wait; this bounds the whole exchange.
        watchdog = threading.Timer(timeout, abort)
        watchdog.daemon = True
        watchdog.start()
        sent = True
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        answer_headers = {k.lower(): v for k, v in response.getheaders()}
        chunks, total = [], 0
        while True:
            chunk = response.read1(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise BadBody("the answer is larger than %d bytes" % limit)
            chunks.append(chunk)
            if time.monotonic() > deadline:
                raise TransportError("timed out while reading the answer", True)
        if time.monotonic() >= deadline:  # the watchdog may have faked the end
            raise TransportError("timed out while reading the answer", True)
        if response.length:  # Content-Length promised more than arrived
            raise TransportError("the connection was cut in the middle of the answer", True)
        return response.status, answer_headers, b"".join(chunks)
    except (TransportError, BadBody):
        raise
    except (socket.timeout, TimeoutError):
        raise TransportError("timed out", sent) from None
    except (OSError, http.client.HTTPException, ValueError) as e:
        if time.monotonic() > deadline:
            raise TransportError("timed out", sent) from None
        raise TransportError("the connection failed: %s" % type(e).__name__, sent) from None
    finally:
        if watchdog:
            watchdog.cancel()
        conn.close()


def body_size(body):
    """Only the size: a hash would let erased content be guessed and tested."""
    return {"bytes": len(body)} if body else None


def basic_header(handle, secret):
    return "Basic " + base64.b64encode(("%s:%s" % (handle, secret)).encode("ascii")).decode("ascii")
