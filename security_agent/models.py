"""Strict Pydantic schemas and severity helpers for structured security audit reports."""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Any, Literal, Optional

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Info"]

SEVERITY_DISPLAY_ORDER: tuple[SeverityLevel, ...] = (
    "Critical",
    "High",
    "Medium",
    "Low",
    "Info",
)

SEVERITY_RANK: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0,
}

_CANONICAL_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}


class FailThreshold(str, Enum):
    """CLI `--fail-on` severity threshold values for CI exit code enforcement."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class OutputFormat(str, Enum):
    """Supported audit report serialization formats."""

    MARKDOWN = "markdown"
    JSON = "json"
    SARIF = "sarif"


_THRESHOLD_MIN_RANK: dict[FailThreshold, int] = {
    FailThreshold.CRITICAL: 4,
    FailThreshold.HIGH: 3,
    FailThreshold.MEDIUM: 2,
    FailThreshold.LOW: 1,
}


def normalize_severity(value: Any) -> SeverityLevel:
    """Normalize severity labels case-insensitively to canonical levels."""
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned in _CANONICAL_SEVERITY_MAP:
            return _CANONICAL_SEVERITY_MAP[cleaned]
    raise ValueError(
        f"Invalid severity `{value}`. Expected one of: Critical, High, Medium, Low, Info."
    )


def _coerce_id(value: Any) -> str:
    """Accept integer or string identifiers from LLMs and normalize to non-empty strings."""
    if isinstance(value, (int, str)):
        text = str(value).strip()
        if text:
            return text
    raise ValueError("Identifier must be a non-empty string or integer.")


def _coerce_rule_ids(value: Any) -> list[str]:
    """Normalize rule IDs from a string or sequence into a non-empty list of strings."""
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError("`rule_ids` must be a list of strings.")


NormalizedSeverity = Annotated[SeverityLevel, BeforeValidator(normalize_severity)]
CoercedId = Annotated[str, BeforeValidator(_coerce_id)]
CoercedRuleIds = Annotated[list[str], BeforeValidator(_coerce_rule_ids)]


class CodePatch(BaseModel):
    """Localized, reversible single-file replacement patch suggested by the LLM."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    original_code: str = Field(..., min_length=1)
    replacement_code: str


class ConfirmedFinding(BaseModel):
    """Validated real vulnerability returned by LLM triage."""

    model_config = ConfigDict(extra="forbid")

    id: CoercedId
    title: str = Field(..., min_length=1)
    severity: NormalizedSeverity
    location: str = Field(..., min_length=1)
    rule_ids: CoercedRuleIds = Field(default_factory=list)
    root_cause: str = Field(..., min_length=1)
    exact_fix: str = Field(..., min_length=1)
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    patch: Optional[CodePatch] = None


class FilteredFalsePositive(BaseModel):
    """Scanner finding discarded during LLM false-positive analysis."""

    model_config = ConfigDict(extra="forbid")

    id: CoercedId
    rule_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)


class ConsolidatedFix(BaseModel):
    """Combined code or configuration fix merging multiple overlapping findings."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1)
    target_file: str = Field(..., min_length=1)
    explanation: str = Field(..., min_length=1)
    code: str = Field(..., min_length=1)
    language: str = ""


class LLMAnalysisPayload(BaseModel):
    """Strict JSON schema expected directly from the LLM (excludes host metadata)."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(..., min_length=1)
    confirmed_findings: list[ConfirmedFinding] = Field(default_factory=list)
    consolidated_fixes: list[ConsolidatedFix] = Field(default_factory=list)
    filtered_false_positives: list[FilteredFalsePositive] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Complete deterministic audit report combining Python metadata and validated LLM analysis."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(..., min_length=1)
    scan_type: str = Field(..., min_length=1)
    model: str = Field(..., min_length=1)
    generated_at: str = Field(..., min_length=1)
    raw_finding_count: int = Field(..., ge=0)
    cached: bool = False
    summary: str = Field(..., min_length=1)
    confirmed_findings: list[ConfirmedFinding] = Field(default_factory=list)
    consolidated_fixes: list[ConsolidatedFix] = Field(default_factory=list)
    filtered_false_positives: list[FilteredFalsePositive] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sort_confirmed_findings(self) -> "AuditReport":
        """Sort confirmed findings deterministically from Critical down to Info."""
        self.confirmed_findings = sorted(
            self.confirmed_findings,
            key=lambda item: (
                -SEVERITY_RANK.get(item.severity, 0),
                item.location,
                item.start_line or 0,
                item.title,
            ),
        )
        return self

    def severity_counts(self) -> dict[SeverityLevel, int]:
        """Return confirmed finding counts keyed by canonical severity level."""
        counts: dict[SeverityLevel, int] = {level: 0 for level in SEVERITY_DISPLAY_ORDER}
        for finding in self.confirmed_findings:
            counts[finding.severity] += 1
        return counts


def count_findings_at_or_above(
    severities: list[str],
    threshold: FailThreshold,
) -> int:
    """Count how many severities meet or exceed the configured `--fail-on` threshold."""
    min_rank = _THRESHOLD_MIN_RANK[threshold]
    total = 0
    for sev in severities:
        try:
            canonical = normalize_severity(sev)
        except ValueError:
            continue
        if SEVERITY_RANK.get(canonical, 0) >= min_rank:
            total += 1
    return total
