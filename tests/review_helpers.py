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


def finding_ids(user):
    return list(dict.fromkeys(re.findall(r"^F\d+", user, re.M)))


def judge_by(decide):
    """A Judge that calls decide(finding_text) -> (score, reason_code, better_query) for each finding."""
    def answer(system, user):
        blocks = {block.split(" |", 1)[0]: block for block in user.split("\n\n")}
        out = []
        for fid in finding_ids(user):
            score, reason, query = decide(blocks[fid])
            out.append({"id": fid, "score": score, "reason_code": reason, "better_query": query})
        return json.dumps({"scores": out})
    return FakeJson(answer)


def judge_all(score):
    return judge_by(lambda text: (score, "ok" if score >= 0.8 else "unclear", ""))


def redactor_choice(disposition, rule_id):
    return FakeJson(lambda system, user: json.dumps({"disposition": disposition, "rule_id": rule_id}))


def redactor_by(decide):
    """A Redactor model that calls decide(prompt) -> (disposition, rule_id)."""
    return FakeJson(lambda system, user: json.dumps(dict(zip(("disposition", "rule_id"), decide(user)))))
