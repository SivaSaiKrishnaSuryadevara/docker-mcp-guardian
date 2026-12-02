"""Drive docker-mcp-guardian over stdio the way an MCP client does, for the README demo.

Setup (see demo.tape): two containers, `web-api` started with an API_KEY and `db-main`.
Run: python docs/demo/demo.py   (DOCKER_HOST must point at the Docker socket)
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

DIM, BOLD, GREEN, RED, CYAN, RESET = "\033[2m", "\033[1m", "\033[32m", "\033[31m", "\033[36m", "\033[0m"


async def session(allow_write: bool):
    env = dict(os.environ, GUARDIAN_ALLOW_WRITE="true" if allow_write else "false", GUARDIAN_LOG_LEVEL="ERROR")
    params = StdioServerParameters(command=sys.executable, args=["-m", "docker_mcp_guardian"], env=env)
    return stdio_client(params)


async def call(s: ClientSession, tool: str, args: dict) -> dict:
    print(f"{CYAN}agent ▸ {tool}({', '.join(f'{k}={v!r}' for k, v in args.items())}){RESET}")
    res = await s.call_tool(tool, args)
    data = json.loads(res.content[0].text)
    await asyncio.sleep(0.6)
    return data


async def main() -> None:
    async with await session(allow_write=False) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        data = await call(s, "list_containers", {})
        for c in data["containers"]:
            print(f"  {c['name']:<10} {c['status']:<8} {c['image']}")
        print()

        data = await call(s, "inspect_container", {"container": "web-api"})
        keys = ", ".join(data["container"]["env_keys"][:2])
        print(f"  env: {keys}, …   {DIM}# keys only, values redacted{RESET}")
        print()

        data = await call(s, "safe_restart_container", {"container": "web-api"})
        print(f"  {RED}✗ {data['error']['code']}{RESET}: {data['error']['message']}")
        print()

    print(f"{BOLD}GUARDIAN_ALLOW_WRITE=true{RESET}")
    async with await session(allow_write=True) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        data = await call(s, "safe_restart_container", {"container": "db-main"})
        print(f"  {RED}✗ {data['error']['code']}{RESET}: {data['error']['message']}")
        data = await call(s, "safe_restart_container", {"container": "web-api"})
        print(f"  {GREEN}✓ restarted {data['container']}{RESET} ({data['status']})")


asyncio.run(main())
