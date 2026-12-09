"""Pydantic schemas for model output. Every state change from model output
goes through one of these, then plain Python."""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from nids.learned_rules import FIELDS


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Evidence(_Strict):
    event_id: int
    reason: str = Field(max_length=200)


class CaseReport(_Strict):
    classification: str = Field(max_length=120)
    summary: str = Field(max_length=1500)
    evidence: list[Evidence] = Field(max_length=20)
    similar_cases: list[int]
    confidence: Literal["low", "med", "high"]
    suggested_followups: list[
        Literal["consider_cidr_block", "likely_false_positive", "needs_more_data", "none"]
    ]


class RuleProposal(_Strict):
    field: Literal[FIELDS]  # type: ignore[valid-type]
    pattern: str = Field(max_length=300)
    description: str = Field(max_length=200)
    example_event_ids: list[int] = Field(max_length=10)
    rationale: str = Field(max_length=1000)
    no_rule: bool = False


class SiteFacts(_Strict):
    facts: list[Annotated[str, Field(max_length=300)]] = Field(max_length=10)


class LabelExceptionProposal(_Strict):
    field: Literal[FIELDS]  # type: ignore[valid-type]
    pattern: str = Field(max_length=300)


class FeedbackProposals(_Strict):
    allowlist: list[Annotated[str, Field(max_length=64)]] = Field(max_length=10)
    site_extensions: list[Annotated[str, Field(max_length=16)]] = Field(max_length=10)
    label_exceptions: list[LabelExceptionProposal] = Field(max_length=5)
