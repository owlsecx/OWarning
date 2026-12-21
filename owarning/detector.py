

from __future__ import annotations
from .deps import Any, Dict, List, Optional, datetime, json, os, psutil, queue, shutil, signal, threading, time
from .alerts import print_alert
from .inotify import DirectoryWatcher
from .metadata import APP_NAME, DEFAULT_PTRACE_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DUMP_EXT_RE, DUMP_FILENAME_RE, VERSION
from .output import OutputConfig
from .process_helpers import collect_process_snapshot, is_pid_alive, read_comm, read_tracer_pid
from .rules import RuleEngine, RuleHit
from .scoring import SEV_ORDER, confidence_from_hits, severity_from_score
from .stats import LiveStats
from .storage import SQLiteStore
from .syslog import SyslogEmitter
from .ui_primitives import err, now_ts
from .utils import abs_path, atomic_append, hostname, normalize_path, safe_mkdir, sha256_partial, to_bool, uname_str

# ───────────────────────────────────────────────────────────────────
#   MAIN DETECTOR
# ───────────────────────────────────────────────────────────────────

class CredGuardLinux(threading.Thread):
    def __init__(self,
                 cfg:        Dict[str, Any],
                 watch_dirs: List[str],
                 out_cfg:    OutputConfig,
                 live_stats: LiveStats) -> None:
        super().__init__(daemon=True, name="credguard-main")
        self.cfg        = cfg
        self.watch_dirs = [d for d in watch_dirs if os.path.isdir(d)]
        self.out_cfg    = out_cfg
        self.stats      = live_stats
        self.quiet      = to_bool(cfg.get("quiet", False))

        self.event_q: queue.Queue = queue.Queue(maxsize=4096)
        self.engine   = RuleEngine(cfg)
        self.stop_evt = threading.Event()

        self.proc_snapshot: Dict[int, Dict[str, Any]] = {}
        self.proc_lock    = threading.Lock()

        self.ptraced: List[Dict[str, Any]] = []
        self.ptrace_lock  = threading.Lock()

        self.seen_files: Dict[str, float] = {}
        self.seen_lock    = threading.Lock()

        # Output sinks
        self.db: Optional[SQLiteStore] = (
            SQLiteStore(out_cfg.db_path) if out_cfg.use_sqlite else None
        )
        self.syslog_emitter: Optional[SyslogEmitter] = (
            SyslogEmitter() if out_cfg.use_syslog else None
        )

        self.severity_threshold     = str(cfg.get("severity_threshold", "MEDIUM")).upper()
        self.defensive_mode         = to_bool(cfg.get("defensive_mode", False))
        self.dry_run                = to_bool(cfg.get("dry_run", True))
        self.scan_interval          = float(cfg.get("scan_interval",
                                                    DEFAULT_SCAN_INTERVAL))
        self.ptrace_scan_interval   = float(cfg.get("ptrace_scan_interval",
                                                    DEFAULT_PTRACE_SCAN_INTERVAL))
        self.kill_on_critical       = to_bool(cfg.get("kill_on_critical", False))
        self.quarantine_on_critical = to_bool(cfg.get("quarantine_on_critical", False))
        self.quarantine_dir         = normalize_path(
            cfg.get("quarantine_dir", abs_path("quarantine")))
        self.max_events_per_min     = int(cfg.get("max_events_per_min", 180))
        self._rate_times: List[float] = []
        self._rate_lock   = threading.Lock()
        self.watcher: Optional[DirectoryWatcher] = None

    # ── Lifecycle ────────────────────────────────────────────────

    def stop(self) -> None:
        self.stop_evt.set()
        try:
            if self.watcher:
                self.watcher.stop()
        except Exception:
            pass

    # ── Rate limiter ─────────────────────────────────────────────

    def _rate_allow(self) -> bool:
        now_t = time.time()
        with self._rate_lock:
            self._rate_times = [t for t in self._rate_times
                                 if now_t - t <= 60.0]
            if len(self._rate_times) >= self.max_events_per_min:
                return False
            self._rate_times.append(now_t)
            return True

    # ── Main thread ──────────────────────────────────────────────

    def run(self) -> None:
        safe_mkdir(self.quarantine_dir)
        self.watcher = DirectoryWatcher(self.watch_dirs, self.event_q)
        self.watcher.start()
        threading.Thread(
            target=self._process_snapshot_loop, daemon=True,
            name="proc-snapshot"
        ).start()
        threading.Thread(
            target=self._ptrace_scan_loop, daemon=True,
            name="ptrace-scan"
        ).start()
        self._event_loop()

    # ── Background loops ─────────────────────────────────────────

    def _process_snapshot_loop(self) -> None:
        while not self.stop_evt.is_set():
            try:
                snap = collect_process_snapshot()
                with self.proc_lock:
                    self.proc_snapshot = snap
            except Exception:
                pass
            time.sleep(self.scan_interval)

    def _ptrace_scan_loop(self) -> None:
        sensitive = set(self.engine.sensitive_names)
        while not self.stop_evt.is_set():
            findings: List[Dict[str, Any]] = []
            try:
                with self.proc_lock:
                    snap = dict(self.proc_snapshot)
                for pid, info in snap.items():
                    name = (info.get("name") or "").lower()
                    if name not in sensitive:
                        continue
                    tracer = read_tracer_pid(pid)
                    if tracer and tracer > 0 and is_pid_alive(tracer):
                        findings.append({
                            "target_pid":  pid,
                            "target_name": info.get("name"),
                            "tracer_pid":  tracer,
                            "tracer_name": read_comm(tracer),
                        })
            except Exception:
                pass
            with self.ptrace_lock:
                self.ptraced = findings
            time.sleep(self.ptrace_scan_interval)

    # ── Event loop ───────────────────────────────────────────────

    def _event_loop(self) -> None:
        while not self.stop_evt.is_set():
            try:
                ev = self.event_q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                if self._rate_allow():
                    self._handle_fs_event(ev)
            except Exception:
                pass

    # ── FS event handler ─────────────────────────────────────────

    def _handle_fs_event(self, ev: Dict[str, Any]) -> None:
        mask = int(ev.get("mask") or 0)
        path = normalize_path(ev.get("path") or "")
        if not path or not os.path.isfile(path):
            return

        try:
            st = os.stat(path)
        except OSError:
            return

        mtime = float(getattr(st, "st_mtime", 0.0) or 0.0)
        ctime = float(getattr(st, "st_ctime", 0.0) or 0.0)
        size  = int(getattr(st,  "st_size",  0)   or 0)

        with self.seen_lock:
            prev = self.seen_files.get(path.lower())
            if prev is not None and prev == mtime:
                return
            self.seen_files[path.lower()] = mtime

        file_info = {"path": path, "size": size, "mtime": mtime, "ctime": ctime}
        base = os.path.basename(path).lower()

        # Fast pre-filter: only proceed if filename, ext, OR size matches
        if not (DUMP_FILENAME_RE.search(base)
                or DUMP_EXT_RE.search(base)
                or size >= self.engine.min_size_bytes):
            return

        file_hits = self.engine.score_file(file_info)
        if any(h.rule == "WhitelistDir" and h.score < 0 for h in file_hits):
            return
        if (any(h.rule == "SmallFileFilter" and h.score < 0 for h in file_hits)
                and not (DUMP_FILENAME_RE.search(base) or DUMP_EXT_RE.search(base))):
            return

        with self.proc_lock:
            proc_snapshot = dict(self.proc_snapshot)

        creator     = self.engine.correlate_creator(path, proc_snapshot)
        corr_hits: List[RuleHit] = []
        if creator:
            corr_hits.append(RuleHit("FileProcessCorrelation", 35,
                                     "Matched via cmdline/open_files"))
            ppid = int(creator.get("ppid") or 0)
            if ppid in proc_snapshot:
                creator["_parent_name"] = proc_snapshot[ppid].get("name", "")
            corr_hits.extend(self.engine.score_process(creator))
            corr_hits.extend(self.engine.procfs_indicators_for_pid(
                int(creator.get("pid") or 0)))

        # Hash file if warranted
        sha = None
        if to_bool(self.cfg.get("hash_files", True)) and (
                size >= self.engine.min_size_bytes
                or DUMP_FILENAME_RE.search(base)
                or DUMP_EXT_RE.search(base)):
            sha = sha256_partial(path, self.engine.hash_max_bytes)
        file_info["sha256"] = sha

        with self.ptrace_lock:
            ptraced = list(self.ptraced)

        ptrace_hits: List[RuleHit] = []
        if ptraced:
            if creator and any(
                    int(x.get("tracer_pid") or 0) == int(creator.get("pid") or 0)
                    for x in ptraced):
                ptrace_hits.append(RuleHit(
                    "TracerPidDetected", 55,
                    "Creator is ptrace tracer of sensitive process"))
            else:
                ptrace_hits.append(RuleHit(
                    "TracerPidDetected", 25,
                    "ptrace tracer detected on sensitive process"))

        all_hits   = file_hits + corr_hits + ptrace_hits
        score      = max(0, min(100, sum(h.score for h in all_hits if h.score > 0)))
        severity   = severity_from_score(score)
        confidence = confidence_from_hits(all_hits)

        if SEV_ORDER.get(severity, 0) < SEV_ORDER.get(self.severity_threshold, 1):
            return

        event_out: Dict[str, Any] = {
            "time":       now_ts(),
            "app":        APP_NAME,
            "version":    VERSION,
            "host": {
                "uname":    uname_str(),
                "hostname": hostname(),
                "uid":      os.getuid(),
                "euid":     os.geteuid(),
            },
            "file": {
                "path":   file_info["path"],
                "size":   file_info["size"],
                "sha256": file_info.get("sha256"),
                "mtime":  file_info["mtime"],
                "ctime":  file_info["ctime"],
            },
            "process":    creator,
            "procfs":     {"mask": mask, "event": "inotify"},
            "ptrace":     ptraced[:20],
            "detections": [h.as_dict() for h in all_hits if h.score != 0],
            "score":      score,
            "severity":   severity,
            "confidence": confidence,
            "mode":       "DEFENSIVE" if self.defensive_mode else "MONITOR",
            "dry_run":    self.dry_run,
            "action":     {"taken": []},
        }

        self._emit(event_out)
        self.stats.record(severity, path,
                          creator.get("pid") if creator else None)

        if self.defensive_mode and severity == "CRITICAL":
            self._defensive_actions(event_out)

    # ── Emit ─────────────────────────────────────────────────────

    def _emit(self, ev: Dict[str, Any]) -> None:
        print_alert(ev, quiet=self.quiet)

        pid  = (ev.get("process") or {}).get("pid")
        line = (f"[{ev.get('time')}] {ev.get('severity')}"
                f" (score={ev.get('score')}, conf={ev.get('confidence')})"
                f" | File={ev.get('file',{}).get('path')}"
                f" | PID={pid}")

        if self.out_cfg.use_log:
            atomic_append(self.out_cfg.log_path, line)
        if self.out_cfg.use_jsonl:
            atomic_append(self.out_cfg.jsonl_path,
                          json.dumps(ev, ensure_ascii=False))
        if self.db:
            try:
                self.db.insert_event(ev)
            except Exception:
                pass
        if self.syslog_emitter:
            try:
                self.syslog_emitter.emit(ev)
            except Exception:
                pass

    # ── Defensive actions ─────────────────────────────────────────

    def _defensive_actions(self, ev: Dict[str, Any]) -> None:
        taken: List[str] = []
        proc  = ev.get("process") or {}
        pid   = proc.get("pid")
        fpath = (ev.get("file") or {}).get("path")

        if self.quarantine_on_critical and fpath and os.path.isfile(fpath):
            try:
                ts    = datetime.now().strftime("%Y%m%d%H%M%S")
                qname = f"{os.path.basename(fpath)}.{ts}.quarantine"
                qpath = os.path.join(self.quarantine_dir, qname)
                if self.dry_run:
                    taken.append(f"quarantine(dry-run):{qpath}")
                else:
                    shutil.move(fpath, qpath)
                    taken.append(f"quarantine:{qpath}")
                    self.stats.record_action("quarantine")
            except Exception as exc:
                err(f"Quarantine failed: {exc}")

        if self.kill_on_critical and isinstance(pid, int) and pid > 1:
            try:
                if self.dry_run:
                    taken.append(f"kill(dry-run):pid={pid}")
                else:
                    if psutil:
                        psutil.Process(pid).terminate()
                    else:
                        os.kill(pid, signal.SIGTERM)
                    taken.append(f"kill:pid={pid}")
                    self.stats.record_action("kill")
            except Exception as exc:
                err(f"Kill failed: {exc}")

        if taken:
            ev["action"]["taken"].extend(taken)
            # Re-emit to update stored record with actions
            if self.out_cfg.use_jsonl:
                atomic_append(self.out_cfg.jsonl_path,
                              json.dumps(ev, ensure_ascii=False))
