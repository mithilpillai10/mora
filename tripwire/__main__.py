"""Main executable entry point for python -m tripwire."""

from __future__ import annotations

import sys
from tripwire.cli import main

if __name__ == "__main__":
    sys.exit(main())
