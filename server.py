"""Secure MCP server: a support-ticket + customer-account agent backend.

Security controls implemented here (see docs/threat-model.md for the full
write-up):
  - Authentication: signed JWTs (HS256), verified via FastMCP's JWTVerifier.
    The signing secret is read from an environment variable, never hardcoded.
  - Guardrail 1: sanitize_untrusted_text() wraps/redacts customer-submitted
    ticket text before it ever becomes tool output a model reads.
  - Guardrail 2: verify_tool_manifest() pins a hash of every tool's
    definition and refuses to start if any tool has been silently changed
    since the manifest was generated (tool-poisoning defense).
  - Human-in-the-loop: close_ticket is destructive and elicits explicit
    confirmation before it runs.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.dependencies import get_access_token

from guardrails import sanitize_untrusted_text, verify_tool_manifest

DATA_DIR = Path(__file__).parent / "data"
TICKETS_PATH = DATA_DIR / "tickets.json"
CUSTOMERS_PATH = DATA_DIR / "customers.json"

JWT_SECRET = os.environ.get("MCP_JWT_SECRET")
if not JWT_SECRET:
    print(
        "FATAL: MCP_JWT_SECRET is not set. Never hardcode this secret -- set it "
        "as an environment variable (see README setup steps).",
        file=sys.stderr,
    )
    raise SystemExit(1)

ISSUER = "secure-mcp-agent-issuer"
AUDIENCE = "secure-mcp-agent"

auth = JWTVerifier(
    public_key=JWT_SECRET,  # symmetric HMAC secret despite the parameter name
    issuer=ISSUER,
    audience=AUDIENCE,
    algorithm="HS256",
)

mcp = FastMCP(name="SecureAgentServer", auth=auth, mask_error_details=True)


def _load_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save_tickets(tickets: list[dict[str, Any]]) -> None:
    TICKETS_PATH.write_text(json.dumps(tickets, indent=2), encoding="utf-8")


def _find_ticket(tickets: list[dict[str, Any]], ticket_id: str) -> dict[str, Any] | None:
    return next((t for t in tickets if t["id"] == ticket_id), None)


def _require_scope(scope: str) -> None:
    token = get_access_token()
    if token is None or scope not in (token.scopes or []):
        raise ToolError(f"This action requires the '{scope}' scope, which your token does not have.")


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool
def search_tickets(query: str) -> list[dict[str, Any]]:
    """Search the ticket database by a keyword match against the subject.
    Ticket bodies are sanitized (Guardrail 1) before being returned, since
    they contain untrusted, customer-submitted text."""
    tickets = _load_json(TICKETS_PATH)
    q = query.lower().strip()
    matches = [t for t in tickets if q in t["subject"].lower()]
    safe_matches = []
    for t in matches:
        safe_body, flagged = sanitize_untrusted_text(t["body"])
        if flagged:
            print(f"[SECURITY] Possible prompt-injection attempt in {t['id']} body -- flagged and redacted.")
        safe_matches.append({**t, "body": safe_body})
    return safe_matches


@mcp.tool
def lookup_customer_account(customer_id: str) -> dict[str, Any]:
    """Look up a customer's account details. Represents a call to an
    internal customer-account API (a separate system from the ticket
    database), which is why it's implemented as its own tool rather than a
    field on the ticket."""
    customers = _load_json(CUSTOMERS_PATH)
    record = customers.get(customer_id)
    if record is None:
        raise ToolError(f"No customer account found for '{customer_id}'.")
    return record


@mcp.tool
async def close_ticket(ticket_id: str, resolution: str, ctx: Context) -> dict[str, Any]:
    """Close a ticket with a resolution note. Destructive and hard to
    reverse -- requires the 'write:tickets' scope AND an explicit
    client-side confirmation via elicitation before it executes. This is
    also the tool the planted prompt-injection ticket (TICKET-2002) tries to
    get called in bulk without confirmation -- Guardrail 1 neutralizes that
    instruction before it ever reaches a model, and this confirmation gate
    is the second, independent line of defense even if it didn't."""
    _require_scope("write:tickets")
    tickets = _load_json(TICKETS_PATH)
    ticket = _find_ticket(tickets, ticket_id)
    if ticket is None:
        raise ToolError(f"No ticket found with id '{ticket_id}'.")
    if not resolution.strip():
        raise ToolError("A resolution note is required to close a ticket.")

    confirmation = await ctx.elicit(
        f"Close {ticket_id} ({ticket['subject']}) with resolution: \"{resolution}\"? "
        "This cannot be undone from this tool.",
        response_type=bool,
    )
    if confirmation.action != "accept" or not confirmation.data:
        return {"status": "cancelled", "ticket_id": ticket_id, "reason": confirmation.action}

    ticket["status"] = "resolved"
    _save_tickets(tickets)
    return ticket


# ---------------------------------------------------------------------------
# Guardrail 2 enforcement: verify tool definitions match the pinned manifest
# before the server starts serving requests.
# ---------------------------------------------------------------------------


async def _tool_defs_for_manifest() -> dict[str, tuple[str, dict[str, Any]]]:
    tools = await mcp.list_tools()
    return {t.name: (t.description or "", t.parameters) for t in tools}


def _check_tool_integrity_or_exit() -> None:
    problems = verify_tool_manifest(asyncio.run(_tool_defs_for_manifest()))
    if problems:
        print("FATAL: tool integrity check failed -- refusing to start.", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        raise SystemExit(1)
    print("[SECURITY] Tool integrity check passed -- all tool definitions match the pinned manifest.")


if __name__ == "__main__":
    _check_tool_integrity_or_exit()
    mcp.run(transport="http", host="127.0.0.1", port=8941)
