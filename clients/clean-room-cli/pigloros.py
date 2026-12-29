#!/usr/bin/env python3
"""Start file of the PiglorOS Gateway v1 command-line client.

Run it as:  python3 -I pigloros.py <command> ...
"""
import os
import sys

# -I leaves the script's own directory off sys.path, so add exactly that one.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pigloros_client.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
