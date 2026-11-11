#!/usr/bin/env python3
"""flagscan.py: scan CTF files for flags.

    python flagscan.py <flag prefix> <file> [more files]
"""
import sys

from toolkit.cli import main

if __name__ == "__main__":
    sys.exit(main())
