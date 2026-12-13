"""Finding model + severity helpers shared by every detector."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def sev_rank(s: str) -> int:
    return _RANK.get(s, 0)


def max_severity(findings: list["Finding"]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=sev_rank)


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    message: str
    evidence: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        if not d["detail"]:
            d.pop("detail")
        return d


def snippet(text: str, start: int, end: int, pad: int = 40, limit: int = 200) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    from .patterns import visible
    out = visible(text[s:e])
    return (("…" if s > 0 else "") + out + ("…" if e < len(text) else ""))[:limit]


def report(findings: list[Finding], **extra) -> dict:
    """Uniform result shape. Never blocks — llmwatch is log + alert only."""
    return {
        "verdict": max_severity(findings),
        "suspicious": any(sev_rank(f.severity) >= _RANK["medium"] for f in findings),
        "blocked": False,
        "findings": [f.to_dict() for f in findings],
        **extra,
    }
