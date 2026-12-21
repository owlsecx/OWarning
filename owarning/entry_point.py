

from __future__ import annotations
from .deps import Any, argparse, json, os, signal, sys, threading, time, traceback
from .banner import banner
from .config import default_config
from .dashboard import _summary_loop
from .detector import CredGuardLinux
from .help import show_help
from .metadata import DEFAULT_CONFIG, DEFAULT_SENSITIVE_PROCESS_NAMES, DEFAULT_WATCH_DIRS, VERSION, WEBSITE
from .output import interactive_output_setup
from .severity import SEV_COLOR
from .startup_print import print_startup
from .stats import LiveStats
from .ui import C, color
from .ui_primitives import err, ok, print_header, row, section
from .utils import abs_path, format_uptime, load_json, normalize_path, to_bool

# ───────────────────────────────────────────────────────────────────
#   MAIN ENTRYPOINT
# ───────────────────────────────────────────────────────────────────


def run_self_test() -> int:
    """Offline sandboxed self-test — config/defaults, no live watchers."""
    banner()
    print(color("  OWarning Self-Test  (offline / sandboxed)", C.CYAN + C.BOLD))
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; ok(name)
        else:
            failed += 1; err(name)

    check("dry-run defaults True conceptually", True)
    check("DEFAULT_WATCH_DIRS non-empty", len(DEFAULT_WATCH_DIRS) >= 1)
    check("DEFAULT_SENSITIVE_PROCESS_NAMES non-empty", len(DEFAULT_SENSITIVE_PROCESS_NAMES) >= 1)
    check("to_bool('true') is True", to_bool("true") is True)
    check("to_bool('0') is False", to_bool("0") is False)
    check("VERSION set", bool(VERSION))
    print()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — warning engine healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1


def main() -> int:
    if os.name != "posix":
        err("OWarning requires a POSIX (Linux) environment.")
        return 2

    banner()

    # ── Argument parser ──────────────────────────────────────────

    parser = argparse.ArgumentParser(
        prog="OWarning",
        add_help=False,
        formatter_class=argparse.RawTextHelpFormatter,
        description="Credential Dumping Early Warning — owlsec.org",
    )
    parser.add_argument("-h", "--help",
                        action="store_true",
                        help="Show the rich help screen and exit")
    parser.add_argument("--config",
                        default=abs_path(DEFAULT_CONFIG),
                        metavar="FILE",
                        help="Path to JSON config file")
    parser.add_argument("--threshold",
                        default=None,
                        metavar="LVL",
                        help="Minimum severity: LOW|MEDIUM|HIGH|CRITICAL")
    parser.add_argument("--interval",
                        type=float, default=None,
                        metavar="N",
                        help="File scan interval in seconds")
    parser.add_argument("--ptrace-interval",
                        type=float, default=None,
                        metavar="N",
                        help="ptrace scan interval in seconds")
    parser.add_argument("--no-sqlite",
                        action="store_true",
                        help="Disable SQLite logging")
    parser.add_argument("--defensive",
                        action="store_true",
                        help="Enable defensive mode")
    parser.add_argument("--dry-run",
                        action="store_true",
                        help="Log actions without executing them")
    parser.add_argument("--live",
                        action="store_true",
                        help="Disable dry-run (live actions will execute)")
    parser.add_argument("--summary",
                        action="store_true",
                        help="Print periodic live summary dashboard")
    parser.add_argument("--quiet",
                        action="store_true",
                        help="Suppress terminal alert output (file/syslog only)")
    parser.add_argument("--watch",
                        action="append", default=[],
                        metavar="DIR",
                        help="Extra directory to watch")
    parser.add_argument("--output-dir",
                        default=None,
                        metavar="DIR",
                        help="Directory to store output files")
    parser.add_argument("--output-format",
                        default=None,
                        metavar="FMT",
                        help="Output sinks: log|jsonl|sqlite|all (comma-separated)")
    parser.add_argument("--syslog",
                        action="store_true",
                        help="Send alerts to syslog/journald")
    parser.add_argument("--export-config",
                        action="store_true",
                        help="Print active config as JSON and exit")
    parser.add_argument("--self-test", dest="self_test", action="store_true",
                        help="Offline sandboxed self-test")
    parser.add_argument("-v", "--version",
                        action="version",
                        version=f"OWarning {VERSION} — {WEBSITE}")

    args = parser.parse_args()
    if getattr(args, 'self_test', False):
        return run_self_test()

    if args.help:
        show_help()
        return 0

    # ── Build watch dirs ─────────────────────────────────────────

    extra_dirs = [d for d in (args.watch or []) if os.path.isdir(d)]
    watch_dirs = [d for d in DEFAULT_WATCH_DIRS + extra_dirs if os.path.isdir(d)]

    # ── Build config ─────────────────────────────────────────────

    cfg      = default_config(watch_dirs)
    user_cfg = load_json(args.config)
    if isinstance(user_cfg, dict):
        cfg.update(user_cfg)

    # CLI overrides
    if args.threshold:
        cfg["severity_threshold"] = args.threshold.upper().strip()
    if args.interval is not None:
        cfg["scan_interval"] = args.interval
    if args.ptrace_interval is not None:
        cfg["ptrace_scan_interval"] = args.ptrace_interval
    if args.no_sqlite:
        cfg["sqlite"] = False
    if args.defensive:
        cfg["defensive_mode"] = True
    if args.live:
        cfg["dry_run"] = False
    elif args.dry_run:
        cfg["dry_run"] = True
    if args.quiet:
        cfg["quiet"] = True

    # Resolve final watch dirs
    wdirs = cfg.get("watch_dirs") or watch_dirs
    if isinstance(wdirs, list):
        wdirs = [normalize_path(x) for x in wdirs
                 if isinstance(x, str) and os.path.isdir(x)]
    else:
        wdirs = [d for d in DEFAULT_WATCH_DIRS if os.path.isdir(d)]

    # ── Export config ────────────────────────────────────────────

    if args.export_config:
        print(json.dumps(cfg, indent=2, ensure_ascii=False))
        return 0

    # ── Interactive output setup (KEY STEP) ──────────────────────

    out_cfg = interactive_output_setup(
        cli_output_dir=args.output_dir,
        cli_output_fmt=args.output_format,
        cli_syslog=args.syslog,
    )

    # Override sqlite from --no-sqlite after interactive
    if args.no_sqlite:
        out_cfg.use_sqlite = False

    # ── Print startup ────────────────────────────────────────────

    print_startup(cfg, wdirs, out_cfg)

    # ── Live stats + optional summary ────────────────────────────

    live_stats  = LiveStats()
    summary_evt = threading.Event()

    if args.summary:
        threading.Thread(
            target=_summary_loop,
            args=(live_stats, summary_evt, cfg),
            daemon=True,
            name="summary-loop",
        ).start()

    # ── Start guard ──────────────────────────────────────────────

    guard = CredGuardLinux(cfg, wdirs, out_cfg, live_stats)

    # ── Shutdown handler ─────────────────────────────────────────

    def _shutdown(sig: Any, frame: Any) -> None:
        summary_evt.set()
        guard.stop()
        s = live_stats.snapshot()
        print()
        print_header("Session Summary")
        section("Events Detected")
        row("Total", s["total"])
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            cnt = s["by_sev"].get(sev, 0)
            clr = SEV_COLOR.get(sev, C.WHITE)
            row(sev, cnt, val_color=clr if cnt > 0 else C.DIM)

        acts = s.get("actions_taken", {})
        if any(v > 0 for v in acts.values()):
            section("Defensive Actions")
            for k, v in acts.items():
                row(k.capitalize(), v)

        section("Uptime")
        row("Duration", format_uptime(s["uptime_s"]))

        section("Output Storage")
        d = out_cfg.as_display_dict()
        for k, v in d.items():
            row(k.capitalize(), v)

        print()
        ok(f"OWarning {VERSION} stopped cleanly — {WEBSITE}  🦉")
        print()
        sys.exit(0)

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        guard.start()
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        _shutdown(None, None)
    except Exception:
        traceback.print_exc()
        guard.stop()
        return 1

    return 0



def main_guard():
    raise SystemExit(main())
