"""Exit codes, client errors and terminal-safe text."""

EXIT_OK = 0
EXIT_INTERNAL = 1       # a fault in this client
EXIT_USAGE = 2          # wrong arguments or unreadable input (argparse uses 2 too)
EXIT_REFUSED = 3        # the Gateway refused; repeating will not help
EXIT_RETRY_LATER = 4    # the Gateway refused for now; the same request may work later
EXIT_UNKNOWN = 5        # outcome unknown: it may or may not have been committed
EXIT_BAD_ANSWER = 6     # the answer broke the contract or a safety limit
EXIT_UNSUPPORTED = 7    # API, schema or contract version not supported
EXIT_UNREACHABLE = 8    # no connection, nothing was sent
EXIT_UNFINISHED = 9     # the resource failed, is incomplete, or did not finish in time


class ClientError(Exception):
    exit_code = EXIT_INTERNAL

    def __init__(self, message, exit_code=None):
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class UsageError(ClientError):
    exit_code = EXIT_USAGE


def safe_text(value, limit=500):
    """Text for the terminal: printable ASCII only, everything else escaped."""
    text = str(value)
    if len(text) > limit:
        text = text[:limit] + "...(cut)"
    return "".join(c if " " <= c <= "~" else "\\u%04x" % ord(c) if ord(c) < 0x10000
                   else "\\U%08x" % ord(c) for c in text)
