#!/usr/bin/env python3
"""HookFinder entry point. Python 3.10+ stdlib only."""
import sys

# Version check BEFORE importing any HookFinder modules, so an old Python
# gets a clear message instead of a syntax/import error from newer code.
if sys.version_info < (3, 10):
    print("HookFinder needs Python 3.10 or newer. Install from python.org, then run start.bat again.")
    raise SystemExit(1)

import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hookfinder.server import serve

def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("port must be a number 1..65535")
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError("port must be 1..65535")
    return port

def main():
    ap = argparse.ArgumentParser(description="HookFinder local app")
    ap.add_argument("--port", type=_port, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    serve(Path(__file__).resolve().parent, port=args.port, open_browser=not args.no_browser)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
