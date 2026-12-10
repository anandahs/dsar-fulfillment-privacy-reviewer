"""One small wrapper for the Redactor and Judge model calls: strict JSON in, token counts out, and a cost cap."""
from __future__ import annotations

import os
from dataclasses import dataclass

# US dollars per million tokens (input, output). Checked December 2026; sources disagree on the newest models, so
# the cost shown is an estimate. A model that is not listed is priced at the most expensive entry.
PRICES_PER_MILLION = {"gpt-4o-mini": (0.15, 0.60), "gpt-4.1": (2.00, 8.00), "gpt-5": (1.25, 10.00),
                      "gpt-5.4": (2.50, 15.00), "gpt-5.5": (5.00, 30.00)}
MOST_EXPENSIVE = (5.00, 30.00)
MAX_OUTPUT_TOKENS = 3000
CHARS_PER_TOKEN = 3                      # rough, on the safe side


def redactor_model() -> str:
    return os.environ.get("OPENAI_MODEL_EXTRACT", "gpt-4o-mini")


def judge_model() -> str:
    return os.environ.get("OPENAI_MODEL_JUDGE", "gpt-5.4")


def cost_cap_usd() -> float:
    return float(os.environ.get("REVIEW_COST_CAP_USD", "0.10"))


def cost_usd(model: str, tokens_in: int, tokens_out: int) -> float:
    price_in, price_out = PRICES_PER_MILLION.get(model, MOST_EXPENSIVE)
    return (tokens_in * price_in + tokens_out * price_out) / 1_000_000


class CostCapExceeded(Exception):
    pass


class CostMeter:
    """Adds up what one run has spent and refuses a call that could go over the cap."""

    def __init__(self, cap_usd: float):
        self.cap, self.spent = cap_usd, 0.0

    def check_before(self, model: str, prompt: str) -> None:
        worst_case = cost_usd(model, len(prompt) // CHARS_PER_TOKEN, MAX_OUTPUT_TOKENS)
        if self.spent + worst_case > self.cap:
            raise CostCapExceeded()

    def add(self, model: str, reply: "Reply") -> None:
        self.spent += cost_usd(model, reply.tokens_in, reply.tokens_out)


@dataclass
class Reply:
    raw: str
    tokens_in: int = 0
    tokens_out: int = 0


class OpenAIJson:
    """Asks the model for JSON that matches a strict schema. Pass a client from openai.OpenAI()."""

    def __init__(self, client, model: str, reasoning_effort: str | None = None):
        self.client, self.model, self.reasoning_effort = client, model, reasoning_effort

    def ask(self, system: str, user: str, schema_name: str, schema: dict) -> Reply:
        options = {"reasoning_effort": self.reasoning_effort} if self.reasoning_effort else {}
        completion = self.client.chat.completions.create(
            model=self.model, max_completion_tokens=MAX_OUTPUT_TOKENS, **options,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            response_format={"type": "json_schema", "json_schema": {"name": schema_name, "strict": True,
                                                                    "schema": schema}})
        usage = completion.usage
        return Reply(completion.choices[0].message.content or "", usage.prompt_tokens, usage.completion_tokens)
