"""Fake Redactor and Judge models for tests. They return scripted JSON and record every prompt they are given."""
import json
import re

from agents.review_llm import Reply


class FakeJson:
    """Stands in for OpenAIJson. `answer(system, user)` returns the raw JSON text. Every prompt is recorded."""

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def ask(self, system, user, schema_name, schema):
        self.prompts.append(user)
        return Reply(self.answer(system, user), 100, 50)


def judge_all(score):
    def answer(system, user):
        return json.dumps({"scores": [{"id": i, "score": score} for i in dict.fromkeys(re.findall(r"^F\d+", user, re.M))]})
    return FakeJson(answer)


def redactor_choice(disposition, rule_id):
    return FakeJson(lambda system, user: json.dumps({"disposition": disposition, "rule_id": rule_id}))
