from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def run_smoke() -> None:
    repo_dir = Path(__file__).resolve().parent.parent
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "gdrive_multi_mcp.server"],
        cwd=str(repo_dir),
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            tools_resp = await session.list_tools()
            tool_names = sorted(t.name for t in tools_resp.tools)
            print(f"Server initialized: {init.serverInfo.name} | Tools count: {len(tool_names)}")
            print("Tools:", ", ".join(tool_names))
            assert len(tool_names) == 21, f"Expected 21 tools, got {len(tool_names)}: {tool_names}"
            res = await session.call_tool("gdrive_list_accounts", {})
            assert not res.isError, f"Tool call returned error: {res}"
            print("gdrive_list_accounts OK")


if __name__ == "__main__":
    asyncio.run(run_smoke())
