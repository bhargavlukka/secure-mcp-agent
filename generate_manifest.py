"""Generates tool_manifest.json, pinning a hash of every registered tool's
(name, description, input_schema).

Run this deliberately, once, whenever a tool's definition legitimately
changes -- never automatically, and never as part of server startup. That
separation is the point: only a human deploy step should be able to move
the pinned hashes forward.

Usage:
    python generate_manifest.py
"""

import asyncio

from server import _tool_defs_for_manifest
from guardrails import write_manifest

if __name__ == "__main__":
    write_manifest(asyncio.run(_tool_defs_for_manifest()))
    print("Wrote tool_manifest.json")
