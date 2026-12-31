from __future__ import annotations

from .deps import Any, Dict, List, os
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .metadata import DEVELOPER, VERSION, WEBSITE
from .ui_primitives import err, now_ts, ok
from .utils import format_uptime, hostname
#   REPORT PAGE OF A SESSION

def session_page(events: List[Dict[str, Any]], stats: Dict[str, Any], watched: List[str]) -> str:
    """Self-contained page; every text is escaped."""
    body = html_tiles([(sev, stats["by_sev"][sev], "") for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
                      + [("Accepted", stats["accepted"], ""), ("Only counted", stats["suppressed"], "above the limit per minute")])
    rows = []
    for ev in reversed(events):
        file, proc = ev["file"] or {}, ev["process"] or {}
        rows.append([ev["time"], (html_chip(ev["severity"], ev["severity"].lower()), ""), ev["score"], ev["confidence"], file.get("path", ""),
                     f"{proc.get('name', '')} ({proc['pid']}): {proc.get('cmdline', '')}" if proc else "",
                     "; ".join(f"{d['rule']}: {d['detail']}" for d in ev["detections"]), "; ".join(ev["action"]["taken"]), file.get("sha256") or ""])
    body += "<h2>Alerts</h2>" + (html_search("Filter by file, process or rule…") + html_table(
        ["Time", "Severity", "Score", "Confidence", "File", "Process", "Rules", "Actions", "SHA-256"], rows, True) if rows else "<p>none</p>")
    if len(events) < stats["total"]:
        body += f"<p>The last {len(events)} of {stats['total']} alerts; the other files hold all.</p>"
    return html_page("OWarning", VERSION, f"{DEVELOPER} · {WEBSITE}", "Session report",
                     [("Host", hostname()), ("End", now_ts()), ("Duration", format_uptime(stats["uptime_s"])), ("Watched", ", ".join(watched))], body)

def write_page(path: str, events: List[Dict[str, Any]], stats: Dict[str, Any], watched: List[str]) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
            f.write(session_page(events, stats, watched))
    except OSError as exc:
        err(f"report page not written: {exc}")
        return
    ok(f"Report page: {path}")
