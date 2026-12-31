

from __future__ import annotations
from .deps import Any, Dict, argparse, json, os, signal, sqlite3, tempfile, threading, time
from .banner import banner
from .config import check_config, default_config
from .dashboard import _summary_loop
from .detector import CredGuardLinux
from .help import show_help
from .interrupt import single_interrupt
from .metadata import DEFAULT_CONFIG, DEFAULT_WATCH_DIRS, VERSION, WEBSITE
from .output import OutputConfig, interactive_output_setup, sink_names
from .process_helpers import process_info
from .scoring import SEV_ORDER
from .severity import SEV_COLOR
from .startup_print import print_startup
from .stats import LiveStats
from .ui import C, color
from .ui_primitives import err, ok, print_header, row, section, warn
from .utils import abs_path, format_uptime, load_json, normalize_path

# ───────────────────────────────────────────────────────────────────
#   MAIN ENTRYPOINT
# ───────────────────────────────────────────────────────────────────


def run_self_test() -> int:
    """Runs the detector on files in an own temporary folder and looks at what it reports."""
    banner()
    print(color("  OWarning Self-Test  (own temporary folder)", C.CYAN + C.BOLD))
    print()
    results = []

    def check(name: str, good: bool) -> None:
        results.append(good)
        (ok if good else err)(name)

    with tempfile.TemporaryDirectory(prefix="owarning_test_", dir="/tmp") as top:
        watched = os.path.join(top, "watched")
        os.mkdir(watched)
        cfg = {**default_config([watched]), "quiet": True, "scan_interval": 0.2, "ptrace_scan_interval": 0.2,
               "accepted": [{"path": "*/known.dump", "reason": "self-test"}]}
        out   = OutputConfig(os.path.join(top, "out"), True, True, True, False, True)
        stats = LiveStats()
        guard = CredGuardLinux(cfg, [watched], out, stats)
        guard.start()
        guard.watcher.ready.wait(5)

        def write(name: str, data: bytes) -> None:
            path = os.path.join(watched, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)

        def reported(name: str) -> bool:
            return any((e["file"] or {}).get("path", "").endswith("/" + name) for e in guard.events)

        write("core.4242", b"x" * 2000000)
        write("notes.txt", b"nothing special")
        write("new/folder/shadow", b"root:x:")
        write("known.dump", b"x")
        end = time.time() + 6
        while time.time() < end and not (reported("core.4242") and reported("shadow") and stats.snapshot()["accepted"]):
            time.sleep(0.1)
        guard.stop()
        guard.write_report()
        check("a core dump in a watched folder is reported", reported("core.4242"))
        check("a file in a folder that appeared later is reported", reported("shadow"))
        check("an ordinary file is not reported", not reported("notes.txt"))
        check("an accepted file is only counted", not reported("known.dump") and stats.snapshot()["accepted"] == 1)
        check("own process is found in /proc", process_info(os.getpid()).get("pid") == os.getpid())
        with open(out.jsonl_path, encoding="utf-8") as fh:
            check("alerts are in the JSON-Lines file", len(fh.readlines()) == len(guard.events) > 0)
        check("the report page is written", os.path.getsize(out.html_path) > 0)
    print()
    if all(results):
        ok(f"all {len(results)} checks passed")
        return 0
    err(f"{results.count(False)} of {len(results)} checks failed")
    return 1

def main() -> int:
    if os.name != "posix":
        err("OWarning requires a POSIX (Linux) environment.")
        return 2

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
                        default=None,
                        metavar="FILE",
                        help="Path to JSON config file")
    parser.add_argument("--threshold",
                        default=None,
                        metavar="LVL",
                        help="Minimum severity: LOW|MEDIUM|HIGH|CRITICAL")
    parser.add_argument("--interval",
                        type=float, default=None,
                        metavar="N",
                        help="Process scan interval in seconds")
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
                        help="Output sinks: log|jsonl|sqlite|html|all (comma-separated)")
    parser.add_argument("--syslog",
                        action="store_true",
                        help="Send alerts to syslog/journald")
    parser.add_argument("--export-config",
                        action="store_true",
                        help="Print active config as JSON and exit")
    parser.add_argument("--self-test", dest="self_test", action="store_true",
                        help="Try the detector in a temporary folder and exit")
    parser.add_argument("-v", "--version",
                        action="version",
                        version=f"OWarning {VERSION} — {WEBSITE}")

    args = parser.parse_args()
    if args.self_test:
        return run_self_test()

    if args.help:
        banner()
        show_help()
        return 0

    # ── Build config ──

    missing = [d for d in args.watch if not os.path.isdir(d)]
    if missing:
        parser.error(f"--watch: not a folder: {', '.join(missing)}")
    cfg = default_config([d for d in DEFAULT_WATCH_DIRS if os.path.isdir(d)])
    path = args.config or abs_path(DEFAULT_CONFIG)
    user_cfg: Dict[str, Any] = {}
    if args.config or os.path.exists(path):
        try:
            user_cfg = load_json(path)
        except (OSError, ValueError) as exc:
            parser.error(f"config {path}: {exc}")
        wrong = check_config(cfg, user_cfg)
        if wrong:
            parser.error(f"config {path}: " + "; ".join(wrong))
        cfg.update(user_cfg)

    # CLI overrides
    if args.threshold:
        cfg["severity_threshold"] = args.threshold.upper().strip()
        if cfg["severity_threshold"] not in SEV_ORDER:
            parser.error("--threshold must be LOW, MEDIUM, HIGH or CRITICAL")
    for key, value in (("scan_interval", args.interval), ("ptrace_scan_interval", args.ptrace_interval)):
        if value is not None:
            if not 0 < value < 86400:
                parser.error("intervals must be above 0")
            cfg[key] = value
    if args.output_format:
        try:
            sink_names(args.output_format)
        except ValueError as exc:
            parser.error(str(exc))
    if args.live and args.dry_run:
        parser.error("--live and --dry-run exclude each other")
    if args.defensive:
        cfg["defensive_mode"] = True
    if args.live:
        cfg["dry_run"] = False
    elif args.dry_run:
        cfg["dry_run"] = True
    if args.quiet:
        cfg["quiet"] = True

    gone = [d for d in cfg["watch_dirs"] if not os.path.isdir(d)]
    cfg["watch_dirs"] = wdirs = list(dict.fromkeys(normalize_path(d) for d in cfg["watch_dirs"] + args.watch if os.path.isdir(d)))

    # ── Export config ──

    if args.export_config:
        print(json.dumps(cfg, indent=2, ensure_ascii=False))
        return 0

    banner()
    if gone:
        warn(f"not a folder, not watched: {', '.join(gone)}")
    if not wdirs:
        err("no folder to watch")
        return 2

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

    try:
        guard = CredGuardLinux(cfg, wdirs, out_cfg, live_stats)
    except (OSError, sqlite3.Error) as exc:
        err(f"cannot write to {out_cfg.output_dir}: {exc}")
        return 1

    # ── Shutdown handler ─────────────────────────────────────────

    def _finish() -> None:
        summary_evt.set()
        guard.stop()
        guard.join(3)
        guard.write_report()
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

        if s["accepted"] or s["suppressed"] or s["problems"]:
            section("Not Shown")
            row("Accepted", s["accepted"])
            row("Above the limit", s["suppressed"])
            row("Failed checks", s["problems"])

        section("Uptime")
        row("Duration", format_uptime(s["uptime_s"]))

        section("Output Storage")
        d = out_cfg.as_display_dict()
        for k, v in d.items():
            row(k.capitalize(), v)

        print()
        ok(f"OWarning {VERSION} stopped cleanly — {WEBSITE}  🦉")
        print()

    def _terminate(sig: Any, frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _terminate)
    guard.start()
    try:
        while guard.is_alive():
            time.sleep(0.5)
        err("the detector stopped by itself")
        return 1
    except KeyboardInterrupt:
        _finish()
    return 0

def main_guard() -> None:
    single_interrupt()
    try:
        raise SystemExit(main())
    except (EOFError, KeyboardInterrupt):
        # while the questions are asked: nothing runs yet
        print(f"\n\n  OWarning not started — {WEBSITE}\n")
        raise SystemExit(130)
