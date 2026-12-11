"""The golden dataset: loads cases from evals/golden.json (scripts/build_golden.py regenerates the file)."""
from __future__ import annotations

import json
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "evals" / "golden.json"


def load_case(case_key: str) -> dict:
    cases = json.loads(GOLDEN.read_text())["cases"]
    return next(case for case in cases if case["case_id"] == case_key)
