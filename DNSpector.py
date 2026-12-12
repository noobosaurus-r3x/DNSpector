#!/usr/bin/env python3
"""Backward-compatible entry point: python3 DNSpector.py example.com -r all"""

import sys

from dnspector.entry import run

if __name__ == "__main__":
    sys.exit(run())
