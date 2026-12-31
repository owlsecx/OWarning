

from __future__ import annotations
from .deps import Any, Dict
from .severity import CONF_COLOR, SEV_COLOR, SEV_ICON
from .ui import C, color, plain
from .ui_primitives import ok, row, section, warn
from .utils import format_bytes

# ───────────────────────────────────────────────────────────────────
#   ALERT PRINTER
# ───────────────────────────────────────────────────────────────────

def print_alert(ev: Dict[str, Any], quiet: bool = False) -> None:
    if quiet:
        return

    sev   = ev.get("severity", "LOW")
    score = ev.get("score", 0)
    conf  = ev.get("confidence", "LOW")
    sclr  = SEV_COLOR.get(sev, C.WHITE)
    cclr  = CONF_COLOR.get(conf, C.WHITE)
    icon  = SEV_ICON.get(sev, "●")

    print()
    print(color("╔" + "═" * 62 + "╗", C.CYAN))
    header = (f" {icon} {sev}  score={score}  conf={conf}  "
              f"{ev.get('time','')}")
    pad    = 62 - len(header)
    print(color("║", C.CYAN) +
          color(f" {icon} ", sclr) +
          color(f"{sev}", sclr) +
          color(f"  score={score}", C.WHITE) +
          color(f"  conf={conf}", cclr) +
          color(f"  {ev.get('time','')}", C.DIM) +
          " " * max(pad, 0) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 62 + "╣", C.CYAN))

    finfo = ev.get("file") or {}
    if finfo:
        section("File")
        row("Path",   plain(finfo["path"]), val_color=sclr)
        row("Size",   format_bytes(finfo["size"]))
        if finfo.get("sha256"):
            part = finfo.get("sha256_of_first_bytes")
            row("SHA256" + (f" (first {format_bytes(part)})" if part else ""), finfo["sha256"], val_color=C.DIM + C.WHITE)

    proc  = ev.get("process") or {}
    if proc:
        section("Process")
        row("PID",     proc.get("pid", "—"), val_color=C.CYAN)
        row("Name",    plain(proc.get("name", "—")), val_color=C.CYAN)
        row("CmdLine", plain(proc.get("cmdline") or ""))
        if proc.get("user"):
            row("User", proc["user"])
        if proc.get("exe"):
            row("Exe",  plain(proc["exe"]), val_color=C.DIM + C.WHITE)

    detections = ev.get("detections") or []
    if detections:
        section("Rule Hits")
        for d in sorted(detections, key=lambda x: -x.get("score", 0)):
            r    = d.get("rule",   "")
            s    = d.get("score",  0)
            det  = d.get("detail", "")
            rclr = (C.RED + C.BOLD if s >= 40 else
                    C.RED          if s >= 30 else
                    C.ORANGE       if s >= 10 else
                    C.DIM)
            sign = f"+{s}" if s >= 0 else str(s)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(r.ljust(30), rclr) +
                  color(sign.ljust(6), C.WHITE) +
                  color(plain(det), C.DIM))

    ptrace = ev.get("ptrace") or []
    if ptrace:
        section("ptrace Findings")
        for pt in ptrace:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"TracerPID={pt.get('tracer_pid')} "
                        f"({plain(pt.get('tracer_name',''))})", C.RED + C.BOLD) +
                  color(f" → Target={pt.get('target_pid')} "
                        f"({plain(pt.get('target_name',''))})", C.ORANGE))

    actions = (ev.get("action") or {}).get("taken", [])
    if actions:
        section("Actions Taken")
        for act in actions:
            if "(" in act:
                warn(act)
            else:
                ok(act)

    mode = ev.get("mode", "MONITOR")
    drun = ev.get("dry_run", True)
    mclr = C.YELLOW if mode == "DEFENSIVE" else C.DIM
    host = ev.get("host", {}).get("hostname", "")

    print()
    print(color("  " + "─" * 60, C.DIM))
    print(color("  mode=", C.DIM) + color(mode, mclr) +
          color("  dry_run=", C.DIM) + color(str(drun), C.DIM) +
          color(f"  host={host}", C.DIM))
    print(color("╚" + "═" * 62 + "╝", C.CYAN))
