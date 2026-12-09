"""Helpers for driving a real stdio MCP server from tests."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent


def server_params(module: str, env: dict | None = None) -> StdioServerParameters:
    return StdioServerParameters(command=sys.executable, args=["-m", module],
                                 env={**os.environ, **(env or {})}, cwd=str(ROOT))


def run_session(module: str, steps, env: dict | None = None):
    """Run `await steps(session)` against a real server.

    Returns (result, stderr_text, protocol_errors). protocol_errors collects anything on stdout that was not
    a valid protocol message.
    """
    protocol_errors: list = []

    async def handler(msg):
        if isinstance(msg, Exception):
            protocol_errors.append(msg)

    async def main(errlog):
        async with stdio_client(server_params(module, env), errlog=errlog) as (r, w):
            async with ClientSession(r, w, message_handler=handler) as s:
                await s.initialize()
                return await steps(s)

    with tempfile.NamedTemporaryFile("w+", suffix=".stderr") as errlog:
        result = asyncio.run(main(errlog))
        errlog.flush()
        errlog.seek(0)
        return result, errlog.read(), protocol_errors


def tool_json(res) -> dict:
    """Parse a tool result. The SDK prefixes error text ('Error executing tool x: {...}')."""
    text = res.content[0].text
    return json.loads(text[text.index("{"):])
