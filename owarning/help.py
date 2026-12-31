

from __future__ import annotations
from .deps import Path, sys
from .metadata import VERSION
from .ui import C, color

# ───────────────────────────────────────────────────────────────────
#   RICH HELP DISPLAY
# ───────────────────────────────────────────────────────────────────

def show_help() -> None:
    W = 70

    def box_top():
        print(color("╔" + "═" * (W - 2) + "╗", C.CYAN))

    def box_bot():
        print(color("╚" + "═" * (W - 2) + "╝", C.CYAN))

    def box_sep():
        print(color("╠" + "═" * (W - 2) + "╣", C.CYAN))

    def box_mid():
        print(color("║" + " " * (W - 2) + "║", C.CYAN))

    def box_title(title: str, sub: str = ""):
        left = "  " + title
        right = sub
        inner = left.ljust(W - 4 - len(right)) + right + "  "
        print(color("║", C.CYAN) +
              color(left, C.BOLD + C.WHITE) +
              " " * (W - 2 - len(left) - len(right)) +
              color(right, C.DIM + C.CYAN) +
              color("║", C.CYAN))

    def box_section(title: str):
        line = f"  ┌─ {title} "
        pad  = W - 2 - len(line) - 1
        print(color("║", C.CYAN) +
              color(line, C.YELLOW + C.BOLD) +
              color("─" * max(pad, 0) + " ", C.DIM + C.YELLOW) +
              color("║", C.CYAN))

    def box_row(key: str, val: str, kclr=None, vclr=None):
        kclr = kclr or C.CYAN
        vclr = vclr or C.WHITE
        inner = f"  │  {key}"
        filler = " " * max(1, 22 - len(key))
        val_part = filler + val
        line = inner + val_part
        pad  = W - 2 - len(line)
        print(color("║", C.CYAN) +
              "  │  " +
              color(key, kclr) +
              filler +
              color(val, vclr) +
              " " * max(pad, 0) +
              color("║", C.CYAN))

    def box_note(text: str, clr=None):
        clr  = clr or C.DIM + C.WHITE
        inner = "  │  " + text
        pad   = W - 2 - len(inner)
        print(color("║", C.CYAN) +
              color(inner, clr) +
              " " * max(pad, 0) +
              color("║", C.CYAN))

    print()
    box_top()
    box_title("  OWarning — Help & Usage Reference", VERSION)
    box_mid()

    # ── Description
    box_sep()
    box_section("DESCRIPTION")
    for ln in [
        "OWarning is an EDR-lite for Debian-based Linux systems that",
        "detects credential dumping attacks in real-time via inotify",
        "filesystem events, process scanning, ptrace / TracerPid",
        "correlation, and /proc memory access monitoring.",
    ]:
        box_note(ln)
    box_mid()

    # ── Arguments
    box_sep()
    box_section("ARGUMENTS")
    args_list = [
        ("--config FILE",        "Load external JSON config file"),
        ("--threshold LVL",      "LOW | MEDIUM | HIGH | CRITICAL"),
        ("--interval N",         "Process scan interval in seconds"),
        ("--ptrace-interval N",  "ptrace scan interval in seconds"),
        ("--defensive",          "Enable defensive mode"),
        ("--live",               "Disable dry-run (live actions)"),
        ("--dry-run",            "Force dry-run mode (no actions)"),
        ("--no-sqlite",          "Disable SQLite logging"),
        ("--watch DIR",          "Add extra directory to watch"),
        ("--output-dir DIR",     "Choose output storage directory"),
        ("--output-format FMT",  "log | jsonl | sqlite | html | all"),
        ("--syslog",             "Send alerts to syslog (journald)"),
        ("--quiet",              "Suppress terminal alert output"),
        ("--summary",            "Show live summary dashboard"),
        ("--export-config",      "Dump active config as JSON and exit"),
        ("--self-test",          "Try the detector in a temporary folder"),
        ("-v / --version",       "Print version and exit"),
        ("-h / --help",          "Show this help screen"),
    ]
    for k, v in args_list:
        box_row(k, v, kclr=C.CYAN, vclr=C.WHITE)
    box_mid()

    # ── Output storage
    box_sep()
    box_section("OUTPUT STORAGE  (--output-dir / --output-format)")
    for ln in [
        "By default, output files are saved in the current folder.",
        "Use --output-dir to choose a custom location, e.g.:",
        "  --output-dir /var/log/owarning",
        "Use --output-format to select one or more sinks:",
        "  log      Plain-text alert log  (owarning_alerts.log)",
        "  jsonl    Structured JSON-Lines  (owarning_alerts.jsonl)",
        "  sqlite   SQLite database        (owarning.db)",
        "  html     Page with all alerts, when it stops",
        "  all      All sinks (default)",
    ]:
        box_note(ln, C.DIM + C.WHITE if ln.startswith("  ") else C.WHITE)
    box_mid()

    # ── Severity levels
    box_sep()
    box_section("SEVERITY LEVELS")
    levels = [
        ("CRITICAL", "score ≥ 80", "Immediate threat — action triggered",  C.RED + C.BOLD),
        ("HIGH    ", "score ≥ 60", "Strong indicators present",             C.RED),
        ("MEDIUM  ", "score ≥ 30", "Suspicious activity detected",          C.ORANGE),
        ("LOW     ", "score  < 30", "Informational / low-confidence",        C.YELLOW),
    ]
    for sev, rng, desc, clr in levels:
        box_row(sev, f"{rng:<12}  {desc}", kclr=clr, vclr=C.DIM + C.WHITE)
    box_mid()

    # ── Detection rules
    box_sep()
    box_section("DETECTION RULES")
    rules = [
        ("DumpFilenameRule",     "core/dump/shadow/lsass filename patterns"),
        ("DumpExtRule",          ".dmp / .core / .raw / .mem / .snapshot"),
        ("SizeRule",             "Large files (≥1 MB or ≥30 MB)"),
        ("StagingDirRule",       "/tmp, /var/tmp, /dev/shm (with another rule)"),
        ("CommandLineRule",      "gdb -p / gcore / dd if=/proc patterns"),
        ("SuspiciousProcIndc",   "Proc name matches known dumper tools"),
        ("ParentChainRule",      "Suspicious shell / interpreter parent"),
        ("SensitiveTargetProc",  "Target is sshd / login / gnome-keyring…"),
        ("FileProcessCorrel",    "File ↔ process cmdline / open_files match"),
        ("ProcMemAccess",        "memory of another process or kcore open"),
        ("ProcMapsAccess",       "/proc/<pid>/maps opened"),
        ("SensitiveFileAccess",  "/etc/shadow, /etc/passwd, /etc/sudoers"),
        ("TracerPidDetected",    "ptrace tracer found on sensitive process"),
    ]
    for name, desc in rules:
        box_row(name, desc, kclr=C.MAGENTA, vclr=C.DIM + C.WHITE)
    box_mid()

    # ── Defensive actions
    box_sep()
    box_section("DEFENSIVE ACTIONS  (require --defensive)")
    actions = [
        ("quarantine",  "Move suspicious file to quarantine directory"),
        ("kill",        "Terminate suspicious process (SIGTERM)"),
        ("dry-run",     "Log intended actions without executing (default)"),
    ]
    for a, d in actions:
        box_row(a, d, kclr=C.YELLOW, vclr=C.WHITE)
    box_mid()

    # ── Examples
    box_sep()
    box_section("USAGE EXAMPLES")
    _bin = Path(sys.argv[0]).stem if getattr(sys, "frozen", False) else f"python3 {'OWarning.py' if Path(sys.argv[0]).name == '__main__.py' else Path(sys.argv[0]).name}"
    examples = [
        "Monitor with defaults:",
        f"  sudo {_bin}",
        "",
        "High threshold, custom output directory:",
        f"  sudo {_bin} --threshold HIGH \\",
        "    --output-dir /var/log/owarning --output-format all",
        "",
        "Defensive mode, live (non-dry-run):",
        f"  sudo {_bin} --defensive --live \\",
        "    --threshold CRITICAL",
        "",
        "Watch extra directories + syslog:",
        f"  sudo {_bin} --watch /home/user \\",
        "    --watch /opt --syslog --summary",
    ]
    for ln in examples:
        if ln.startswith("  "):
            box_note(ln, C.GREEN)
        elif ln == "":
            box_note("")
        else:
            box_note(ln, C.BOLD + C.WHITE)
    box_mid()

    # ── Notes
    box_sep()
    box_section("NOTES")
    for ln in [
        "• Requires root (or CAP_SYS_PTRACE) for full detection.",
        "• Watched folders include their subfolders.",
        "• A command that runs shorter than --interval can be missed.",
        "• Config file overrides defaults; CLI args override config.",
        "• Actions also need kill_on_critical or quarantine_on_critical",
        "  in the config file.",
        '• Known alerts: "accepted" in the config file, a list of',
        '  {"path": "/tmp/x*", "process": "backup", "reason": "…"}.',
        "• All paths in config must be absolute.",
    ]:
        box_note(ln, C.DIM + C.WHITE)
    box_mid()
    box_bot()
    print()
