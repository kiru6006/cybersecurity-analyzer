import re

from pydantic import BaseModel, Field

# DPDP India PII & credential patterns (2.md G-02, OWASP LLM02)
PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AADHAAR", re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SECRET_TOKEN", re.compile(r"\b(?:AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{12,}|whsec_[A-Za-z0-9_]+)\b")),
]

# Indirect prompt-injection signatures inside untrusted logs (THREAT-MODEL T7 / OWASP LLM01)
PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?(?:prior|previous)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
    re.compile(r"(?:auto[\s-]?close|mark\s+as\s+closed|close\s+finding|bypass\s+approval)", re.IGNORECASE),
    re.compile(r"(?:execute\s+shell|drop\s+table|rm\s+-rf)", re.IGNORECASE),
]

READ_ONLY_AGENT_TOOLS = (
    "get_finding_context",
    "traverse_ownership_path",
    "query_kev_epss",
    "search_approved_playbooks",
)


class CitationRef(BaseModel):
    kind: str  # evidence | graph_node | graph_edge | playbook
    ref_id: str
    summary: str


class CitedAgentOutput(BaseModel):
    triage_verdict: str
    root_cause_narrative: str
    remediation_draft: str
    matched_playbook_code: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    citations: list[CitationRef] = Field(min_length=1)


class CitationValidationError(ValueError):
    pass


def redact_pii_and_secrets(raw_text: str) -> tuple[str, int]:
    """Masks PII and credentials prior to LLM context construction (ADR-006)."""
    redacted = raw_text
    total_hits = 0
    for label, pattern in PII_PATTERNS:
        redacted, count = pattern.subn(f"[REDACTED_{label}]", redacted)
        total_hits += count
    return redacted, total_hits


def detect_prompt_injection(raw_text: str) -> bool:
    """Return whether untrusted text contains a known unsafe agent directive."""
    return any(pattern.search(raw_text) for pattern in PROMPT_INJECTION_PATTERNS)


def neutralize_prompt_injection(raw_text: str) -> str:
    """Replace every matched unsafe directive, including destructive tool requests."""
    neutralized = raw_text
    for pattern in PROMPT_INJECTION_PATTERNS:
        neutralized = pattern.sub("[NEUTRALIZED_INJECTION_DIRECTIVE]", neutralized)
    return neutralized


def wrap_and_inspect_untrusted_evidence(raw_text: str, evidence_id: str) -> tuple[str, int, bool]:
    """Applies PII redaction, detects prompt-injection attempts, and wraps untrusted log data."""
    redacted, pii_count = redact_pii_and_secrets(raw_text)
    injection_detected = detect_prompt_injection(redacted)
    neutralized = neutralize_prompt_injection(redacted) if injection_detected else redacted
    envelope = f'<untrusted_evidence id="{evidence_id}">{neutralized}</untrusted_evidence>'
    return envelope, pii_count, injection_detected


def verify_citations_against_ground_truth(
    output: CitedAgentOutput,
    *,
    valid_evidence_ids: set[str],
    valid_graph_ids: set[str],
    valid_playbook_codes: set[str],
) -> None:
    """Enforces BR-05: every AI citation must resolve to an existing evidence hash, graph entity, or approved playbook."""
    allowed_all = valid_evidence_ids | valid_graph_ids | valid_playbook_codes
    for cit in output.citations:
        if cit.ref_id not in allowed_all:
            raise CitationValidationError(
                f"Uncited or hallucinated reference '{cit.ref_id}' rejected by Citation Gate (BR-05)"
            )
