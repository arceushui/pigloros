"""Opening the files the client keeps or appends to, without being led elsewhere."""
import os
import stat


class Unsafe(Exception):
    """The path is not a file or directory this client will trust. The text says why."""


def check(info, kind, forbidden):
    if stat.S_ISLNK(info.st_mode):
        raise Unsafe("it is a symbolic link")
    if not kind(info.st_mode):
        raise Unsafe("it is not a regular file" if kind is stat.S_ISREG else "it is not a directory")
    if info.st_uid != os.geteuid():
        raise Unsafe("it belongs to another user")
    if info.st_mode & forbidden:
        raise Unsafe("other users can %s it (use chmod go-rwx)" % ("read or change" if forbidden & 0o044 else "change"))


def open_own(path, flags, forbidden):
    """A descriptor of a regular file of ours. Raises OSError or Unsafe."""
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        if os.path.islink(path):
            raise Unsafe("it is a symbolic link") from None
        raise
    try:
        check(os.fstat(fd), stat.S_ISREG, forbidden)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_own(path, limit):
    with os.fdopen(open_own(path, os.O_RDONLY, 0o022), "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise Unsafe("it is too large")
    return data
