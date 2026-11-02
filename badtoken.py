"""Standalone entry point: python badtoken.py --help."""
from badtoken.cli import main

if __name__ == "__main__":
    # The script and installed console command intentionally use the same CLI.
    raise SystemExit(main())
