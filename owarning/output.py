

from __future__ import annotations
from .deps import Any, Dict, List, Optional, os, sys
from .metadata import DEFAULT_DB_NAME, DEFAULT_JSONL_NAME, DEFAULT_LOG_NAME
from .ui import C, color
from .utils import abs_path, safe_mkdir

# ───────────────────────────────────────────────────────────────────
#   OUTPUT MANAGER  (choose sinks + directory interactively)
# ───────────────────────────────────────────────────────────────────

class OutputConfig:
    def __init__(self,
                 output_dir:    str,
                 use_log:       bool,
                 use_jsonl:     bool,
                 use_sqlite:    bool,
                 use_syslog:    bool,
                 use_html:      bool = False) -> None:
        try:
            safe_mkdir(output_dir)
        except OSError as e:
            fallback = abs_path("owarning_output")
            if os.path.abspath(fallback) == os.path.abspath(output_dir):
                raise
            print(color(f"  [!] Cannot create output directory {output_dir}: {e}", C.YELLOW))
            print(color(f"      Using {fallback} instead.", C.YELLOW))
            output_dir = fallback
            safe_mkdir(output_dir)
        self.output_dir = output_dir
        self.use_log    = use_log
        self.use_jsonl  = use_jsonl
        self.use_sqlite = use_sqlite
        self.use_syslog = use_syslog
        self.use_html   = use_html
        self.html_path  = os.path.join(output_dir, "owarning_report.html")
        self.db_path    = os.path.join(output_dir, DEFAULT_DB_NAME)
        self.log_path   = os.path.join(output_dir, DEFAULT_LOG_NAME)
        self.jsonl_path = os.path.join(output_dir, DEFAULT_JSONL_NAME)

    def as_display_dict(self) -> Dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "log":        self.log_path   if self.use_log    else "(disabled)",
            "jsonl":      self.jsonl_path if self.use_jsonl  else "(disabled)",
            "sqlite":     self.db_path    if self.use_sqlite else "(disabled)",
            "html":       self.html_path + "  (when it stops)" if self.use_html else "(disabled)",
            "syslog":     "enabled"       if self.use_syslog else "(disabled)",
        }


SINKS = ("log", "jsonl", "sqlite", "html")

def sink_names(fmt: str) -> List[str]:
    """Sinks of "log,html" or "all"; ValueError for anything else."""
    names = [n.strip() for n in fmt.lower().split(",") if n.strip()]
    wrong = [n for n in names if n not in SINKS + ("all",)]
    if wrong or not names:
        raise ValueError(f"unknown output format: {', '.join(wrong) or '(empty)'}")
    return list(SINKS) if "all" in names else names

def _answer() -> str:
    """What was typed; without a terminal (a service) the default."""
    return input().strip() if sys.stdin.isatty() else ""

def interactive_output_setup(cli_output_dir: Optional[str],
                              cli_output_fmt: Optional[str],
                              cli_syslog:     bool) -> OutputConfig:
    """
    If --output-dir and --output-format are not supplied via CLI,
    ask the user interactively where to store results and which
    output sinks to enable.
    """
    print()
    print(color("╔══════════════════════════════════════════════════╗", C.CYAN))
    print(color("║  ", C.CYAN) +
          color("OUTPUT STORAGE SETUP", C.BOLD + C.WHITE) +
          color("                            ║", C.CYAN))
    print(color("╠══════════════════════════════════════════════════╣", C.CYAN))
    print(color("║  ", C.CYAN) +
          color("Where should OWarning save detection results?       ", C.DIM + C.WHITE) +
          color("║", C.CYAN))
    print(color("╚══════════════════════════════════════════════════╝", C.CYAN))
    print()

    # ── Determine output directory ────────────────────────────────
    if cli_output_dir:
        output_dir = cli_output_dir
        print(color(f"  [*] Output directory (from CLI): ", C.CYAN) +
              color(output_dir, C.WHITE))
    else:
        default_dir = abs_path("owarning_output")
        print(color("  Output directory options:", C.YELLOW + C.BOLD))
        choices = [
            ("1", default_dir,               "In the current folder (default)"),
            ("2", "/var/log/owarning",        "/var/log/owarning"),
            ("3", "/tmp/owarning",            "/tmp/owarning (ephemeral)"),
            ("4", None,                       "Enter custom path"),
        ]
        for num, path, desc in choices:
            print(f"    {color(num, C.CYAN)}  {color(path or desc, C.WHITE)}"
                  + (color(f"  — {desc}", C.DIM) if path else ""))
        print()
        sys.stdout.write(color("  Choice [1-4, default=1]: ", C.CYAN))
        sys.stdout.flush()
        choice = _answer() or "1"

        if choice == "2":
            output_dir = "/var/log/owarning"
        elif choice == "3":
            output_dir = "/tmp/owarning"
        elif choice == "4":
            sys.stdout.write(color("  Enter path: ", C.CYAN))
            sys.stdout.flush()
            output_dir = _answer() or default_dir
        else:
            output_dir = default_dir

    output_dir = os.path.expanduser(output_dir)
    print()

    # ── Determine output format ───────────────────────────────────
    if cli_output_fmt:
        fmt = cli_output_fmt.lower()
    else:
        print(color("  Output format / sinks:", C.YELLOW + C.BOLD))
        fmt_choices = [
            ("1", "all",    "All sinks: log + jsonl + sqlite + html (recommended)"),
            ("2", "log",    "Plain-text .log only"),
            ("3", "jsonl",  "JSON-Lines only"),
            ("4", "sqlite", "SQLite database only"),
            ("5", "log,jsonl",    "Log + JSON-Lines"),
            ("6", "log,sqlite",   "Log + SQLite"),
            ("7", "jsonl,sqlite", "JSON-Lines + SQLite"),
            ("8", "log,html",     "Log + page with all alerts when it stops"),
        ]
        for num, code, desc in fmt_choices:
            print(f"    {color(num, C.CYAN)}  {color(code.ljust(14), C.WHITE)}"
                  f"  {color(desc, C.DIM)}")
        print()
        sys.stdout.write(color("  Choice [1-8, default=1]: ", C.CYAN))
        sys.stdout.flush()
        fchoice = _answer() or "1"
        mapping = {str(i + 1): c for i, (_, c, _) in enumerate(fmt_choices)}
        fmt = mapping.get(fchoice, "all")

    sinks = sink_names(fmt)

    # ── Syslog ────────────────────────────────────────────────────
    use_syslog = cli_syslog
    if not use_syslog and not cli_output_fmt:
        print()
        sys.stdout.write(color("  Also send alerts to syslog/journald? [y/N]: ", C.CYAN))
        sys.stdout.flush()
        use_syslog = _answer().lower() in ("y", "yes")

    print()
    return OutputConfig(
        output_dir=output_dir,
        use_log="log" in sinks,
        use_jsonl="jsonl" in sinks,
        use_sqlite="sqlite" in sinks,
        use_syslog=use_syslog,
        use_html="html" in sinks,
    )
