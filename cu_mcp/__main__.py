"""Allow `python -m cu_mcp ...` execution."""

from __future__ import annotations

import sys

from cu_mcp.cli import main

if __name__ == "__main__":
    sys.exit(main())
