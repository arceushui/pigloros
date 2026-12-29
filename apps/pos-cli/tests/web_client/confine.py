#!/usr/bin/env python3
"""Run Python in a root that holds only the interpreter, its libraries, a client and one folder.

Test-only. Root runs it as the first process of new mount and PID namespaces:

    confine.py UID GID CLIENT_DIR WORK_DIR PYTHON_ARGUMENT...

The client folder appears read-only at `/client` and the work folder, the only writable
place, at its own path. The interpreter then runs as UID and GID with no supplementary
group, no capability, `no_new_privs` and an empty environment.
"""

import ctypes
import os
import subprocess
import sys

# A folder every host has; the tmpfs on it is seen in this mount namespace only.
ROOT = "/run"
PR_SET_NO_NEW_PRIVS = 38


def mount(*arguments: str) -> None:
    # `-n`: no record under `/run/mount`, which would land in the new root.
    subprocess.run(["/usr/bin/mount", "-n", *arguments], check=True)


def bind(source: str, target: str, mode: str = "ro") -> None:
    """Show `source` at `target` of the new root."""
    inside = ROOT + target
    if os.path.isdir(source):
        os.makedirs(inside, exist_ok=True)
    else:
        os.makedirs(os.path.dirname(inside), exist_ok=True)
        with open(inside, "w", encoding="ascii"):
            pass
    mount("--bind", source, inside)
    mount("-o", f"remount,bind,{mode},nosuid,nodev", inside)


def main(arguments: list[str]) -> None:
    user, group = int(arguments[0]), int(arguments[1])
    client, work, program = arguments[2], arguments[3], arguments[4:]
    interpreter = os.path.realpath("/usr/bin/python3")
    libc = ctypes.CDLL(None, use_errno=True)

    os.umask(0o022)
    mount("-t", "tmpfs", "-o", "mode=755,nosuid,nodev", "confined", ROOT)
    for folder in ("/usr/lib", "/usr/lib64", "/lib", "/lib64"):
        if os.path.islink(folder):
            os.symlink(os.readlink(folder), ROOT + folder)
        elif os.path.isdir(folder):
            bind(folder, folder)
    bind(interpreter, interpreter)
    bind(client, "/client")
    bind(work, work, "rw")
    os.mkdir(ROOT + "/proc")
    mount("-t", "proc", "-o", "nosuid,nodev,noexec", "proc", ROOT + "/proc")
    mount("-o", "remount,ro,nosuid,nodev", ROOT)

    os.chroot(ROOT)
    os.chdir(work)
    os.setgroups([])
    os.setresgid(group, group, group)
    os.setresuid(user, user, user)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs")
    os.execve(interpreter, [interpreter, "-I", "-B", *program], {})


if __name__ == "__main__":
    main(sys.argv[1:])
