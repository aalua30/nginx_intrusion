"""Test doubles for the agent layer. No network."""
from pydantic import BaseModel


class FakeStructuredLLM:
    """Returns or raises `responses` in order; dict responses are validated
    through the requested schema. Records (schema, system, user) per call."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def invoke(self, schema, system, user):
        self.calls.append((schema, system, user))
        if not self._responses:
            raise AssertionError("FakeStructuredLLM ran out of responses")
        r = self._responses.pop(0)
        if isinstance(r, BaseException):
            raise r
        if isinstance(r, dict):
            return schema.model_validate(r)
        assert isinstance(r, BaseModel)
        return r


def fake_tags(*models):
    def _fetch(url, timeout):
        return {"models": list(models)}
    return _fetch


class FakeFactExtractor:
    """Returns a fixed list of facts; records the notes it was given."""

    def __init__(self, facts):
        self._facts = list(facts)
        self.notes = []

    def extract(self, note):
        self.notes.append(note)
        return list(self._facts)
