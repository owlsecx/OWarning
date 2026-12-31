

from __future__ import annotations
from .deps import Dict
from .ui import C

# ───────────────────────────────────────────────────────────────────
#   SEVERITY / CONFIDENCE MAPS
# ───────────────────────────────────────────────────────────────────

SEV_COLOR: Dict[str, str] = {
    "CRITICAL": C.BG_RED + C.BOLD + C.WHITE,
    "HIGH":     C.RED + C.BOLD,
    "MEDIUM":   C.ORANGE,
    "LOW":      C.YELLOW,
}
SEV_ICON: Dict[str, str] = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}
CONF_COLOR: Dict[str, str] = {
    "HIGH":   C.RED,
    "MEDIUM": C.ORANGE,
    "LOW":    C.DIM + C.WHITE,
}
