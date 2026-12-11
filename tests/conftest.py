"""Fast/slow split. Files that start real MCP servers, Postgres or models are marked `slow`.

Plain `pytest` runs only the fast tests (see addopts in pyproject.toml). The full run: `pytest -m ""`
(with `uv run --env-file .env` so the database tests do not skip).
"""
import pytest

SLOW_FILES = {"test_app.py", "test_db.py", "test_discoverer.py", "test_docstore_server.py", "test_dsar_db_server.py",
              "test_graph.py", "test_item_view.py", "test_live_openai.py", "test_packager.py", "test_policy_search.py",
              "test_review.py", "test_tracing.py"}


def pytest_collection_modifyitems(items):
    for item in items:
        if item.path.name in SLOW_FILES:
            item.add_marker(pytest.mark.slow)
