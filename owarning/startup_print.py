

from __future__ import annotations
from .deps import Any, Dict, List, os
from .metadata import VERSION, WEBSITE
from .output import OutputConfig
from .severity import SEV_COLOR
from .ui import C
from .ui_primitives import err, nfo, ok, print_header, row, section, sep, warn
from .utils import format_bytes

# ───────────────────────────────────────────────────────────────────
#   STARTUP PRINT
# ───────────────────────────────────────────────────────────────────

def print_startup(cfg:        Dict[str, Any],
                  watch_dirs: List[str],
                  out_cfg:    OutputConfig) -> None:
    print_header("Startup Configuration")

    section("Watch Directories")
    if watch_dirs:
        for d in watch_dirs:
            ok(d)
    else:
        err("No valid watch directories found!")

    section("Detection Settings")
    threshold = cfg.get("severity_threshold", "MEDIUM")
    mode      = "DEFENSIVE" if cfg.get("defensive_mode") else "MONITOR"
    drun      = cfg.get("dry_run", True)
    mclr      = C.YELLOW if mode == "DEFENSIVE" else C.CYAN
    tclr      = SEV_COLOR.get(threshold, C.WHITE)

    row("Threshold",      threshold, val_color=tclr)
    row("Mode",           mode,      val_color=mclr)
    row("Dry-run",        str(drun), val_color=C.YELLOW if drun else C.RED)
    row("Scan interval",  f"{cfg.get('scan_interval', 1.0)}s")
    row("ptrace interval",f"{cfg.get('ptrace_scan_interval', 1.5)}s")
    row("Min file size",  format_bytes(int(cfg.get("min_size_bytes", 0))))
    row("Max events/min", str(cfg.get("max_events_per_min", 180)))
    row("Hash files",     str(cfg.get("hash_files", True)))
    row("procfs watch",   str(cfg.get("procfs_watch", True)))
    if cfg.get("accepted"):
        row("Accepted",   f"{len(cfg['accepted'])} entries")
    if os.geteuid() != 0:
        warn("not root: processes of other users cannot be looked at")
    if cfg.get("defensive_mode") and not (cfg.get("kill_on_critical") or cfg.get("quarantine_on_critical")):
        warn("defensive mode has nothing to do: set kill_on_critical or quarantine_on_critical in the config file")

    if cfg.get("kill_on_critical"):
        warn("kill_on_critical = True — processes will be terminated on CRITICAL" + (" (dry-run: only noted)" if drun else ""))
    if cfg.get("quarantine_on_critical"):
        warn(f"quarantine_on_critical = True → {cfg.get('quarantine_dir')}")

    section("Output Storage")
    od = out_cfg.as_display_dict()
    row("Directory", od["output_dir"], val_color=C.CYAN)
    row("Log file",  od["log"])
    row("JSONL",     od["jsonl"])
    row("SQLite",    od["sqlite"])
    row("HTML page", od["html"])
    row("Syslog",    od["syslog"])

    print()
    nfo("Authorized and defensive use only — " + WEBSITE)
    print()
    sep()
    ok(f"OWarning {VERSION} is running — press Ctrl+C to stop.")
    sep()
    print()
