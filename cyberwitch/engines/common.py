"""Shared result model used by every detection engine.

Each engine returns a :class:`ScanResult` made of transparent *findings*.
The verdict is derived from the findings with a simple, explainable scoring
model — CyberWitch never claims something is safe without saying which checks
were actually performed.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from ..i18n import N_, _

# Severity -> score contribution
SEVERITY_WEIGHT = {
    "info": 0,
    "low": 10,
    "medium": 25,
    "high": 45,
    "critical": 100,
}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

DANGEROUS = "dangerous"
SUSPICIOUS = "suspicious"
CLEAN = "clean"
UNKNOWN = "unknown"

VERDICT_LABELS = {
    DANGEROUS: N_("Dangereux"),
    SUSPICIOUS: N_("Suspect"),
    CLEAN: N_("Aucune menace détectée"),
    UNKNOWN: N_("Indéterminé"),
}


def verdict_label(verdict: str) -> str:
    return _(VERDICT_LABELS[verdict]) if verdict in VERDICT_LABELS else verdict

DANGER_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 30


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    category: str = "general"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Source:
    """A check that was performed (or skipped) to reach the verdict."""

    name: str
    status: str  # ok | hit | skipped | error
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    verdict: str = UNKNOWN
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    # ---------------------------------------------------------------- build
    def add(self, severity: str, title: str, detail: str = "", category: str = "general") -> None:
        if severity not in SEVERITY_WEIGHT:
            raise ValueError(f"unknown severity {severity!r}")
        # avoid exact duplicates
        for f in self.findings:
            if f.title == title and f.detail == detail:
                return
        self.findings.append(Finding(severity, title, detail, category))

    def source(self, name: str, status: str, detail: str = "") -> None:
        self.sources.append(Source(name, status, detail))

    def finalize(self, analysed: bool = True) -> "ScanResult":
        """Compute score and verdict from the findings."""
        self.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
        score = sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)
        self.score = min(100, score)
        if any(f.severity == "critical" for f in self.findings) or self.score >= DANGER_THRESHOLD:
            self.verdict = DANGEROUS
        elif self.score >= SUSPICIOUS_THRESHOLD:
            self.verdict = SUSPICIOUS
        elif analysed:
            self.verdict = CLEAN
        else:
            self.verdict = UNKNOWN
        return self

    # --------------------------------------------------------------- export
    @property
    def label(self) -> str:
        return verdict_label(self.verdict)

    def findings_dicts(self) -> list[dict]:
        return [f.to_dict() for f in self.findings]

    def sources_dicts(self) -> list[dict]:
        return [s.to_dict() for s in self.sources]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "verdict": self.verdict,
            "label": self.label,
            "score": self.score,
            "findings": self.findings_dicts(),
            "sources": self.sources_dicts(),
            "extra": self.extra,
        }

    def top_reasons(self, n: int = 5) -> list[str]:
        return [f.title for f in self.findings if f.severity != "info"][:n]
