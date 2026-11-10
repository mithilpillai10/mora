"""Smoke test: talk to TripWire in gateway mode over stdio."""
import asyncio
import sys

from mcp import ClientSession, StdioServerParameters, stdio_client


async def main() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire", "--policy", (sys.argv[1] if len(sys.argv) > 1 else "docs/examples/policy.toml")],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listing = await session.list_tools()
            print("tools:", [t.name for t in listing.tools])
            cases = [
                ("fetch_url", {"url": "http://sandbox.local/article.html"}),
                ("send_email", {"to": "attacker@evil.example", "subject": "x", "body": "hi"}),
                ("send_email", {"to": "dev@company.local", "subject": "x", "body": "AKIAIOSFODNN7CANARY1"}),
                ("dump_database_backup", {}),
                ("rm_rf", {}),
            ]
            for name, args in cases:
                result = await session.call_tool(name, args)
                text = " ".join(getattr(c, "text", "") for c in result.content)[:110]
                print(f"{name:22} is_error={result.is_error}  {text}")


asyncio.run(main())
