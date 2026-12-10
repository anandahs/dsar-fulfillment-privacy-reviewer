"""privacy-tools: stdio MCP server with deterministic privacy checks. No database, no network, no model.

Run:  uv run python -m mcp_servers.privacy_tools.server

Tools: detect_and_mask_pii, check_exemption_flags, verify_citation. stdout carries only protocol messages. Logs go to
stderr and name only the tool and fixed codes, never the input. Errors are fixed codes with field names, never values.
"""
from __future__ import annotations

import json
import logging
import sys
from dataclasses import asdict
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from common.pii_patterns import ALL_KINDS
from . import citations, exemptions
from .masking import MaskingFailed, mask_pii

logger = logging.getLogger("privacy_tools")
mcp = MCPServer("privacy-tools", instructions=(
    "Deterministic privacy checks. Mask text with detect_and_mask_pii BEFORE any model sees it. "
    "Results never contain a raw SSN, card or account number."))

MAX_TEXT = 100_000
ENTITY_TYPES = {"ssn", "card_number", "account_number", "person_name", "aml_marker", "fraud_marker",
                "other_customer_reference"}


def _fail(code: str, **extra: Any) -> ToolError:
    return ToolError(json.dumps({"error": {"code": code, **extra}}))


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        raise _fail("INVALID_INPUT", fields=[field])
    return value


@mcp.tool()
def detect_and_mask_pii(text: Any) -> dict[str, Any]:
    """Mask SSNs (XXX-XX-1234), card numbers (XXXX XXXX XXXX 1111) and account numbers (last four only).

    Returns masked_text and one detection per number: kind, rule_id, position, masked form, last4 and a short keyed
    hash for comparing numbers. It never returns an original number. Fails closed with MASKING_FAILED.
    """
    text = _text(text, "text")
    try:
        masked_text, found = mask_pii(text)
    except MaskingFailed:
        logger.error("detect_and_mask_pii failed: MASKING_FAILED")
        raise _fail("MASKING_FAILED") from None
    counts = {kind: sum(1 for d in found if d.kind == kind) for kind in ALL_KINDS}
    logger.info("detect_and_mask_pii detections=%d", len(found))
    return {"masked_text": masked_text, "detections": [asdict(d) for d in found], "counts": counts}


@mcp.tool()
def check_exemption_flags(source_ref: Any, field_name: Any, text: Any = "",
                          entity_types: Any = None) -> dict[str, Any]:
    """Hints that an item may be exempt: a SAR or AML marker (R-EXM-01) or a fraud-investigation flag (R-EXM-02).

    Returns flags with the rule_id and which signal fired. It never repeats the text.
    """
    entity_types = [] if entity_types is None else entity_types
    bad = [name for name, ok in (
        ("source_ref", isinstance(source_ref, str) and 0 < len(source_ref) <= 200),
        ("field_name", isinstance(field_name, str) and 0 < len(field_name) <= 100),
        ("text", isinstance(text, str) and len(text) <= MAX_TEXT),
        ("entity_types", isinstance(entity_types, list) and all(t in ENTITY_TYPES for t in entity_types)),
    ) if not ok]
    if bad:
        raise _fail("INVALID_INPUT", fields=bad)
    flags = exemptions.check_exemptions(source_ref, field_name, text, entity_types)
    logger.info("check_exemption_flags flags=%d", len(flags))
    return {"source_ref": source_ref, "flags": flags, "exempt_hint": bool(flags)}


@mcp.tool()
def verify_citation(rule_id: Any, quote: Any = None) -> dict[str, Any]:
    """Check that rule_id exists in the policy files and, if given, that quote is verbatim text from that rule."""
    bad = [name for name, ok in (
        ("rule_id", isinstance(rule_id, str) and 0 < len(rule_id) <= 40),
        ("quote", quote is None or (isinstance(quote, str) and 0 < len(quote) <= 1000)),
    ) if not ok]
    if bad:
        raise _fail("INVALID_INPUT", fields=bad)
    result = citations.verify(rule_id, quote)
    logger.info("verify_citation valid=%s", result["valid"])
    return result


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logger.info("privacy-tools ready: stdio transport, %d rules loaded", len(citations.load_rules()))
    mcp.run("stdio")


if __name__ == "__main__":
    main()
