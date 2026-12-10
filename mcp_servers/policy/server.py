"""policy: stdio MCP server with one tool, search_policy, over the policy rules in data/policies.

Run:  uv run python -m mcp_servers.policy.server

The models and the in-memory index load on the first search (a few seconds). stdout carries only protocol messages.
Logs go to stderr and name only the tool and counts, never the query. Queries must be masked descriptions: a query
with an SSN, card or account number is rejected, because queries are saved in the audit trail and may be rewritten
by a model call.
"""
from __future__ import annotations

import json
import logging
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from common.pii_patterns import ALL_KINDS, find_pii

logger = logging.getLogger("policy")
mcp = MCPServer("policy", instructions=(
    "Search the bank's privacy policy rules. Send a masked description of the item, never the value. "
    "Choose only from the rule_ids returned, then check the choice with verify_citation."))

MAX_QUERY = 1000


def _fail(code: str, **extra: Any) -> ToolError:
    return ToolError(json.dumps({"error": {"code": code, **extra}}))


@mcp.tool()
def search_policy(query: Any) -> dict[str, Any]:
    """Return the 3 best-matching policy rules as {rule_id, text, score}. The score is the rerank score."""
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY:
        raise _fail("INVALID_INPUT", fields=["query"])
    if find_pii(query, ALL_KINDS):
        raise _fail("PII_IN_QUERY")                       # nothing is searched, logged or sent anywhere
    try:
        from . import retrieval                           # imported here so the models load on the first search
        results = retrieval.search(query.strip())
    except Exception as exc:
        logger.error("search_policy failed: %s", type(exc).__name__)       # the type only, never the message
        raise _fail("MODELS_UNAVAILABLE") from None
    logger.info("search_policy results=%d", len(results))
    return {"results": results}


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logger.info("policy ready: stdio transport, models load on the first search")
    mcp.run("stdio")


if __name__ == "__main__":
    main()
