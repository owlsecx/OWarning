

from __future__ import annotations
from .deps import Any, Dict, threading, time
from .severity import SEV_COLOR
from .stats import LiveStats
from .ui import C, color
from .utils import format_uptime

# ───────────────────────────────────────────────────────────────────
#   LIVE SUMMARY DASHBOARD
# ───────────────────────────────────────────────────────────────────

def _summary_loop(stats: LiveStats,
                  stop_evt: threading.Event,
                  cfg: Dict[str, Any]) -> None:
    interval = float(cfg.get("summary_interval", 5.0))
    while not stop_evt.is_set():
        time.sleep(interval)
        if stop_evt.is_set():
            break
        s      = stats.snapshot()
        up_str = format_uptime(s["uptime_s"])

        parts = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            cnt  = s["by_sev"].get(sev, 0)
            clr  = SEV_COLOR.get(sev, C.WHITE)
            parts.append(color(f"{sev}:{cnt}", clr if cnt > 0 else C.DIM))

        acts = s.get("actions_taken", {})
        act_str = ""
        if any(v > 0 for v in acts.values()):
            act_str = color(
                "  | quarantine:" + str(acts.get("quarantine", 0)) +
                " kill:" + str(acts.get("kill", 0)), C.YELLOW)

        line = (color("\n  ┌─ LIVE SUMMARY ─────────────────────────\n  │ ", C.CYAN + C.BOLD) +
                color(f"uptime={up_str}  total={s['total']}  ", C.WHITE) +
                "  ".join(parts) +
                act_str)
        if s["last_time"]:
            line += color(f"  last={s['last_time']}", C.DIM)
        print(line)
