"""Report, from inside the client's confinement, what a program there can see and do."""

import json
import os


def writable(folder: str) -> bool:
    try:
        with open(folder + "/probe", "x", encoding="ascii"):
            pass
    except OSError:
        return False
    os.remove(folder + "/probe")
    return True


def status(name: str) -> str:
    with open("/proc/self/status", encoding="ascii") as lines:
        return next(line.split()[1] for line in lines if line.startswith(name + ":"))


with open("/proc/net/route", encoding="ascii") as table:
    routes = len(table.readlines()) - 1
print(
    json.dumps(
        {
            "root": sorted(set(os.listdir("/")) - {"lib", "lib64"}),
            "programs": os.listdir("/usr/bin"),
            "processes": [name for name in os.listdir("/proc") if name.isdigit()],
            "user": os.getuid(),
            "groups": os.getgroups(),
            "capabilities": [status("CapPrm"), status("CapEff")],
            "no_new_privs": status("NoNewPrivs"),
            # The interpreter sets this one itself for an empty environment.
            "environment": sorted(set(os.environ) - {"LC_CTYPE"}),
            "routes": routes,
            "writable": [
                folder
                for folder in ("/", "/client", "/usr/lib", os.getcwd())
                if writable(folder)
            ],
        }
    )
)
