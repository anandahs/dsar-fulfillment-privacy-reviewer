"""Downloads the three local models once (about 160 MB) into .cache/fastembed, then checks a search works offline.

    uv run python scripts/download_models.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp_servers.policy import retrieval  # noqa: E402

top = retrieval.search("an internal note says a suspicious activity report was filed")
print("models ready; best rule for the test query:", top[0]["rule_id"])
print("cache:", retrieval.os.environ["FASTEMBED_CACHE_PATH"])
