

from __future__ import annotations
from .deps import List
from .rules import RuleHit

# ───────────────────────────────────────────────────────────────────
#   SCORING HELPERS
# ───────────────────────────────────────────────────────────────────

SEV_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

def severity_from_score(score: int) -> str:
    if score >= 80: return "CRITICAL"
    if score >= 60: return "HIGH"
    if score >= 30: return "MEDIUM"
    return "LOW"

def confidence_from_hits(hits: List[RuleHit]) -> str:
    names = {h.rule for h in hits if h.score > 0}
    if "TracerPidDetected" in names and (
            "ProcMemAccess" in names or "CommandLineRule" in names):
        return "HIGH"
    if "ProcMemAccess" in names or "SensitiveFileAccess" in names:
        return "HIGH"
    if len([h for h in hits if h.score > 0]) >= 3:
        return "MEDIUM"
    return "LOW"
