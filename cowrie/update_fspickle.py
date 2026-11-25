#!/usr/bin/env python3
"""Deprecated compatibility wrapper.

The real implementation lives in `setup_decoy_files.py`, which reads your own
canary token from `canary_assets/` or `CANARY_TOKEN_URL`. No token is stored
in this repository.

The Dockerfile no longer calls this file. It is kept so existing operational
scripts that reference `update_fspickle.py` keep working.
"""

import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "setup_decoy_files.py")

if not os.path.isfile(TARGET):
    print(f"[FATAL] {TARGET} not found", file=sys.stderr)
    sys.exit(1)

print("[!] update_fspickle.py is deprecated; running setup_decoy_files.py")
runpy.run_path(TARGET, run_name="__main__")
