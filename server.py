#!/usr/bin/env python3
"""Backward-compatible launcher for running the ARTEX MCP server directly."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from artex_mcp.server import ArtexClient, client, main, server  # noqa: E402

__all__ = ["ArtexClient", "client", "main", "server"]

if __name__ == "__main__":
    main()
