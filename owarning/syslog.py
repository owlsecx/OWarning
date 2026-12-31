

from __future__ import annotations
from .deps import Any, Dict, syslog

# ───────────────────────────────────────────────────────────────────
#   SYSLOG INTEGRATION
# ───────────────────────────────────────────────────────────────────

class SyslogEmitter:
    _PRIO = {
        "CRITICAL": syslog.LOG_CRIT,
        "HIGH":     syslog.LOG_ERR,
        "MEDIUM":   syslog.LOG_WARNING,
        "LOW":      syslog.LOG_NOTICE,
    }

    def __init__(self) -> None:
        syslog.openlog(
            ident="OWarning",
            logoption=syslog.LOG_PID,
            facility=syslog.LOG_SECURITY if hasattr(syslog, "LOG_SECURITY")
                     else syslog.LOG_DAEMON,
        )

    def emit(self, ev: Dict[str, Any]) -> None:
        sev   = ev.get("severity", "LOW")
        score = ev.get("score", 0)
        fpath = "".join(c if c.isprintable() else "?" for c in (ev.get("file") or {}).get("path", "—"))
        pid   = (ev.get("process") or {}).get("pid", "—")
        msg   = (f"OWarning [{sev}] score={score} "
                 f"file={fpath} pid={pid}")
        prio  = self._PRIO.get(sev, syslog.LOG_INFO)
        syslog.syslog(prio, msg)
