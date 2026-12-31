

from __future__ import annotations
from .deps import Any, Dict, Optional, threading, time
from .ui_primitives import now_short

# ───────────────────────────────────────────────────────────────────
#   LIVE STATS TRACKER
# ───────────────────────────────────────────────────────────────────

class LiveStats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total   = 0
        self.by_sev: Dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0
        }
        self.last_event_time: Optional[str] = None
        self.last_file:       Optional[str] = None
        self.last_pid:        Optional[int] = None
        self.start_time = time.time()
        self.actions_taken: Dict[str, int] = {"quarantine": 0, "kill": 0}
        self.accepted   = 0
        self.suppressed = 0
        self.problems   = 0

    def accept(self) -> None:
        with self._lock:
            self.accepted += 1

    def suppress(self) -> int:
        with self._lock:
            self.suppressed += 1
            return self.suppressed

    def problem(self) -> int:
        with self._lock:
            self.problems += 1
            return self.problems

    def record(self, severity: str,
               fpath:    Optional[str],
               pid:      Optional[int]) -> None:
        with self._lock:
            self.total += 1
            self.by_sev[severity] = self.by_sev.get(severity, 0) + 1
            self.last_event_time  = now_short()
            self.last_file        = fpath
            self.last_pid         = pid

    def record_action(self, action_type: str) -> None:
        with self._lock:
            self.actions_taken[action_type] = \
                self.actions_taken.get(action_type, 0) + 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total":         self.total,
                "by_sev":        dict(self.by_sev),
                "last_time":     self.last_event_time,
                "last_file":     self.last_file,
                "last_pid":      self.last_pid,
                "uptime_s":      int(time.time() - self.start_time),
                "actions_taken": dict(self.actions_taken),
                "accepted":      self.accepted,
                "suppressed":    self.suppressed,
                "problems":      self.problems,
            }
