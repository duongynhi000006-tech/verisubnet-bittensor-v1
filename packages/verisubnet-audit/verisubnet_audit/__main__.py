# SPDX-License-Identifier: MIT
"""Module entrypoint enabling `python3 -m verisubnet_audit ...`."""

import sys

sys.dont_write_bytecode = True

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
