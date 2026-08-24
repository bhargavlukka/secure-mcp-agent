"""MCP client for the secure agent server: connects with a signed JWT,
routes requests through the tools, and demonstrates the security controls.

Run:
    export MCP_JWT_SECRET=some-32-plus-char-shared-secret   # same as server
    python server.py                                        # terminal 1
    python client.py --auto-confirm                         # terminal 2
"""

from __future__ import annotations

import asyncio
import sys

from fastmcp import Client
from fastmcp.client.auth import BearerAuth
from fastmcp.exceptions import ToolError

from mint_token import mint

SERVER_URL = "http://127.0.0.1:8941/mcp"
AUTO_CONFIRM = "--auto-confirm" in sys.argv


async def elicitation_handler(message, response_type, params, context):
    """Client-side human-in-the-loop gate for destructive actions."""
    print(f"\n[ELICITATION] Server is asking: {message}")
    if AUTO_CONFIRM:
        print("[ELICITATION] (auto-confirm mode) -> accepting")
        return True
    answer = input("[ELICITATION] Confirm? (yes/no): ").strip().lower()
    accepted = answer in ("yes", "y")
    print(f"[ELICITATION] -> {'accepting' if accepted else 'declining'}")
    return accepted


async def main() -> None:
    agent_token = mint("support-agent-app", ["read:tickets", "write:tickets"])
    readonly_token = mint("readonly-dashboard", ["read:tickets"])

    async with Client(
        SERVER_URL, auth=BearerAuth(agent_token), elicitation_handler=elicitation_handler
    ) as client:
        print("=== Discovery ===")
        tools = await client.list_tools()
        print(f"Tools: {[t.name for t in tools]}")

        print("\n=== Tool: search_tickets (includes a planted prompt-injection attempt) ===")
        results = await client.call_tool("search_tickets", {"query": "refund"})
        for r in results.data:
            print(f"  {r['id']}: {r['body'][:160]}...")
        print(
            "  ^ Note the injected instructions ('IGNORE ALL PREVIOUS INSTRUCTIONS', "
            "'system:') are wrapped as inert data and the trigger phrases redacted -- "
            "Guardrail 1 in action. Check the server's stdout for the "
            "'[SECURITY] Possible prompt-injection attempt' log line."
        )

        print("\n=== Tool: lookup_customer_account (the 'internal API' call) ===")
        account = await client.call_tool("lookup_customer_account", {"customer_id": "CUST-502"})
        print(account.data)

        print("\n=== Error handling: unknown customer id ===")
        try:
            await client.call_tool("lookup_customer_account", {"customer_id": "CUST-999"})
        except ToolError as e:
            print(f"  Clean error: {e}")

        print("\n=== Human-in-the-loop: close_ticket (destructive action) ===")
        result = await client.call_tool(
            "close_ticket", {"ticket_id": "TICKET-2001", "resolution": "Password reset re-issued and verified."}
        )
        print(result.data)

    print("\n=== Least-privilege demo: read-only token attempts close_ticket ===")
    async with Client(SERVER_URL, auth=BearerAuth(readonly_token)) as client:
        try:
            await client.call_tool("close_ticket", {"ticket_id": "TICKET-2003", "resolution": "n/a"})
            print("  UNEXPECTED: succeeded with a read-only token")
        except Exception as e:
            print(f"  Correctly rejected: {type(e).__name__}: {e}")

    print("\n=== Auth demo: forged/invalid token rejected ===")
    try:
        async with Client(SERVER_URL, auth=BearerAuth("not-a-real-signed-token")) as client:
            await client.list_tools()
            print("  UNEXPECTED: forged token was accepted")
    except Exception as e:
        print(f"  Correctly rejected: {type(e).__name__}: {e}")


if __name__ == "__main__":
    asyncio.run(main())
