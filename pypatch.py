#!/usr/bin/env python3
"""CLI and GUI entry point for pypatch."""

from __future__ import annotations

import sys

from pypatch.cli import main

if __name__ == "__main__":
    sys.exit(main())
