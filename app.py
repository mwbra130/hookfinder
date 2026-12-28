#!/usr/bin/env python3
"""HookFinder entry point. Python 3.10+ stdlib only."""
import argparse, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hookfinder.server import serve

def main():
    ap = argparse.ArgumentParser(description="HookFinder local app")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    if sys.version_info < (3, 10):
        print("HookFinder needs Python 3.10 or newer. Install from python.org, then run start.bat again.")
        return 1
    serve(Path(__file__).resolve().parent, port=args.port, open_browser=not args.no_browser)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
