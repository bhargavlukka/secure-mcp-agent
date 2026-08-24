"""Mints a signed JWT for a demo client, using the same shared secret the
server verifies against (MCP_JWT_SECRET).

This stands in for a real OAuth 2.1 authorization server / identity
provider, which is out of scope for a local demo -- see
docs/threat-model.md for what a production deployment would use instead
(a real IdP issuing short-lived tokens, not a locally-minted one with no
expiry-renewal flow).

Usage:
    python mint_token.py agent   --scopes read:tickets write:tickets
    python mint_token.py readonly --scopes read:tickets
"""

from __future__ import annotations

import os
import sys
import time

import jwt

ISSUER = "secure-mcp-agent-issuer"
AUDIENCE = "secure-mcp-agent"


def mint(client_id: str, scopes: list[str], ttl_seconds: int = 3600) -> str:
    secret = os.environ.get("MCP_JWT_SECRET")
    if not secret:
        print("FATAL: MCP_JWT_SECRET is not set.", file=sys.stderr)
        raise SystemExit(1)
    now = int(time.time())
    payload = {
        "sub": client_id,
        "client_id": client_id,
        "scope": " ".join(scopes),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("Usage: python mint_token.py <client_id> [--scopes s1 s2 ...]", file=sys.stderr)
        raise SystemExit(1)
    client_id = args[0]
    scopes = ["read:tickets"]
    if "--scopes" in args:
        scopes = args[args.index("--scopes") + 1 :]
    token = mint(client_id, scopes)
    print(token)
