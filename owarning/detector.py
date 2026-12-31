from __future__ import annotations
from .deps import Any, Dict, List, Optional, OrderedDict, Set, Tuple, date, datetime, fnmatchcase, json, os, queue, shutil, signal, stat, threading, time
from .alerts import print_alert
from .html_report import write_page
from .inotify import DirectoryWatcher, IN_CLOSE_WRITE, IN_CREATE, IN_MODIFY, IN_MOVED_TO
from .metadata import APP_NAME, VERSION
from .output import OutputConfig
from .process_helpers import collect_process_snapshot, get_open_files_by_pid, process_info, read_tracer_pid
from .rules import RuleEngine, RuleHit, is_memory_file
from .scoring import SEV_ORDER, confidence_from_hits, severity_from_score
from .stats import LiveStats
from .storage import SQLiteStore
from .syslog import SyslogEmitter
from .ui_primitives import err, now_ts, warn
from .utils import atomic_append, hostname, normalize_path, safe_mkdir, sha256_partial, to_bool, uname_str
#   MAIN DETECTOR

KEEP_EVENTS = 5000                              # of a session, for its report page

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

        self.event_q: queue.Queue = queue.Queue()
        self.engine   = RuleEngine(cfg)
        self.stop_evt = threading.Event()

        self.proc_snapshot: Dict[int, Dict[str, Any]] = {}
        self.proc_lock    = threading.Lock()
        self.ptraced: List[Dict[str, Any]] = []
        self.emit_lock    = threading.Lock()

        # path → (state of the file, severity it was reported with)
        self.seen_files: "OrderedDict[str, Tuple[Any, int]]" = OrderedDict()
        self.still_open: Dict[str, float] = {}
        self.reported: Set[Any] = set()
        self.events: List[Dict[str, Any]] = []

        # Output sinks
        self.db: Optional[SQLiteStore] = (
            SQLiteStore(out_cfg.db_path) if out_cfg.use_sqlite else None
        )
        self.syslog_emitter: Optional[SyslogEmitter] = (
            SyslogEmitter() if out_cfg.use_syslog else None
        )

        self.severity_threshold     = str(cfg["severity_threshold"]).upper().strip()
        self.defensive_mode         = to_bool(cfg["defensive_mode"])
        self.dry_run                = to_bool(cfg["dry_run"])
        self.scan_interval          = float(cfg["scan_interval"])
        self.ptrace_scan_interval   = float(cfg["ptrace_scan_interval"])
        self.kill_on_critical       = to_bool(cfg["kill_on_critical"])
        self.quarantine_on_critical = to_bool(cfg["quarantine_on_critical"])
        self.quarantine_dir         = normalize_path(cfg["quarantine_dir"])
        self.max_events_per_min     = int(cfg["max_events_per_min"])
        self.accepted = [e for e in cfg["accepted"] if not e.get("expires") or date.fromisoformat(str(e["expires"])) >= date.today()]
        self._rate_times: List[float] = []
        self.watcher = DirectoryWatcher(self.watch_dirs, self.event_q, [out_cfg.output_dir, self.quarantine_dir])

    # ── Lifecycle ──

    def stop(self) -> None:
        self.stop_evt.set()
        self.watcher.stop()

    def write_report(self) -> None:
        """The session as a page, if that is wanted."""
        if self.out_cfg.use_html:
            with self.emit_lock:
                write_page(self.out_cfg.html_path, self.events, self.stats.snapshot(), self.watch_dirs)

    # ── Rate limiter ──

    def _rate_allow(self) -> bool:
        """Limits alerts, not what is looked at; what is left out is counted."""
        now_t = time.time()
        self._rate_times = [t for t in self._rate_times if now_t - t <= 60.0]
        if len(self._rate_times) >= self.max_events_per_min:
            if self.stats.suppress() == 1:
                warn(f"more than {self.max_events_per_min} alerts in a minute: further ones are only counted")
            return False
        self._rate_times.append(now_t)
        return True

    # ── Main thread ──

    def run(self) -> None:
        self.watcher.start()
        for name, job, pause in (("proc-scan", self._scan_processes, self.scan_interval),
                                 ("ptrace-scan", self._scan_memory_access, self.ptrace_scan_interval)):
            threading.Thread(target=self._repeat, args=(job, pause), daemon=True, name=name).start()
        self._event_loop()

    def _repeat(self, job: Any, pause: float) -> None:
        while not self.stop_evt.is_set():
            self._guarded(job)
            self.stop_evt.wait(pause)

    def _guarded(self, job: Any, *args: Any) -> None:
        """One failure must not end the watch, and must not be hidden either."""
        try:
            job(*args)
        except Exception as exc:
            if self.stats.problem() <= 5:
                err(f"check failed ({type(exc).__name__}: {exc})")

    # ── Processes ──

    def _once(self, *key: Any) -> bool:
        if key in self.reported:
            return False
        self.reported.add(key)
        return True

    def _with_parent(self, info: Dict[str, Any]) -> Dict[str, Any]:
        with self.proc_lock:
            parent = self.proc_snapshot.get(info.get("ppid") or 0)
        return {**info, "_parent_name": parent["name"] if parent else ""}

    def _scan_processes(self) -> None:
        """A dumper that is running now, whether or not it writes a file."""
        snap = collect_process_snapshot()
        with self.proc_lock:
            self.proc_snapshot = snap
        for pid, info in snap.items():
            if pid == os.getpid() or not info["cmdline"]:
                continue
            info = self._with_parent(info)
            hits = self.engine.score_process(info)
            if any(h.rule == "CommandLineRule" for h in hits) and self._once("cmd", pid, info["create_time"], info["cmdline"]):
                self._report(None, info, hits, [], "process")

    def _scan_memory_access(self) -> None:
        """Who traces a sensitive process or has the memory of another one open."""
        with self.proc_lock:
            snap = dict(self.proc_snapshot)
        sensitive = set(self.engine.sensitive_names)
        found: List[Dict[str, Any]] = []
        for pid, info in snap.items():
            if info["name"].lower() in sensitive:
                tracer = read_tracer_pid(pid)
                who = process_info(tracer) if tracer else {}
                if who:
                    found.append({"target_pid": pid, "target_name": info["name"], "tracer_pid": tracer, "tracer_name": who["name"]})
        self.ptraced = found
        for item in found:
            who = process_info(item["tracer_pid"])
            if who and self._once("trace", item["tracer_pid"], who["create_time"], item["target_pid"]):
                hits = self.engine.score_process(self._with_parent(who)) + [
                    RuleHit("TracerPidDetected", 55, f"Traces {item['target_name']} ({item['target_pid']})"),
                    RuleHit("SensitiveTargetProcess", 15, f"Sensitive target process: {item['target_name']}")]
                self._report(None, who, hits, [item], "ptrace")
        if not self.engine.procfs_watch:
            return
        for pid, info in snap.items():
            if pid == os.getpid():
                continue
            for path in get_open_files_by_pid(pid):
                if is_memory_file(path, pid) and self._once("mem", pid, info["create_time"], path):
                    target = snap.get(int(path.split("/")[2])) if path != "/proc/kcore" else None
                    hits = self.engine.score_process(self._with_parent(info)) + [RuleHit("ProcMemAccess", 45, f"Open: {path}")]
                    if target and target["name"].lower() in sensitive:
                        hits.append(RuleHit("SensitiveTargetProcess", 15, f"Sensitive target process: {target['name']}"))
                    self._report(None, info, hits, [], "procfs")

    # ── Event loop ──

    def _event_loop(self) -> None:
        while not self.stop_evt.is_set():
            try:
                ev = self.event_q.get(timeout=min(self.scan_interval, 0.5))
            except queue.Empty:
                ev = None
            if ev:
                self._guarded(self._take, ev["path"], ev["mask"])
            # a dump that is still being written is looked at again and again
            now = time.time()
            for path in [p for p, t in self.still_open.items() if now - t >= self.scan_interval]:
                self.still_open[path] = now
                self._guarded(self._check_file, path, IN_MODIFY)

    def _take(self, path: str, mask: int) -> None:
        if mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
            self.still_open.pop(path, None)
            self._check_file(path, mask)
        elif mask & IN_MODIFY:
            self.still_open.setdefault(path, time.time())
        elif mask & IN_CREATE:
            try:
                linked = os.lstat(path).st_nlink > 1    # a second name for a file: nothing is written
            except OSError:
                return
            if linked:
                self._check_file(path, mask)

    # ── FS event handler ──

    def _check_file(self, path: str, mask: int) -> None:
        path = normalize_path(path)
        try:
            st = os.lstat(path)
        except OSError:
            self.still_open.pop(path, None)
            return
        if not stat.S_ISREG(st.st_mode):
            return
        state = (st.st_ino, st.st_mtime_ns, st.st_size)
        known, level = self.seen_files.pop(path, (None, -1))
        self.seen_files[path] = (state, level)
        while len(self.seen_files) > 20000:
            self.seen_files.popitem(last=False)
        if known == state:
            return

        hits = self.engine.score_file({"path": path, "size": st.st_size})
        if not hits or any(h.rule == "WhitelistDir" for h in hits):
            return
        with self.proc_lock:
            snap = dict(self.proc_snapshot)
        creator = self.engine.correlate_creator(path, snap)
        if creator:
            creator = self._with_parent(creator)
            about = self.engine.score_process(creator) + self.engine.procfs_indicators_for_pid(creator["pid"])
            # knowing who wrote a file is a sign only if the program is one
            weight = 35 if any(h.rule in ("SuspiciousProcessIndicator", "CommandLineRule", "ProcMemAccess") for h in about) else 0
            hits += [RuleHit("FileProcessCorrelation", weight, f"Written by {creator['name']} ({creator['pid']})")] + about
        ptraced = list(self.ptraced)
        if ptraced:
            own = bool(creator) and any(x["tracer_pid"] == creator["pid"] for x in ptraced)
            hits.append(RuleHit("TracerPidDetected", 55 if own else 25,
                                "Creator is ptrace tracer of sensitive process" if own else "ptrace tracer detected on sensitive process"))

        limit = self.engine.hash_max_bytes
        file_info = {"path": path, "size": st.st_size, "mtime": st.st_mtime, "ctime": st.st_ctime, "sha256": None, "sha256_of_first_bytes": None}
        if SEV_ORDER[self._severity(hits)[1]] <= level:
            return                              # reported already, and not worse now
        if to_bool(self.cfg["hash_files"]) and mask != IN_MODIFY:
            digest = sha256_partial(path, limit)
            file_info["sha256"] = digest
            file_info["sha256_of_first_bytes"] = limit if st.st_size > limit else None
        severity = self._report(file_info, creator, hits, ptraced, "inotify")
        if severity:
            self.seen_files[path] = (state, SEV_ORDER[severity])

    @staticmethod
    def _severity(hits: List[RuleHit]) -> Tuple[int, str]:
        score = max(0, min(100, sum(h.score for h in hits)))
        return score, severity_from_score(score)

    def _is_accepted(self, file_info: Optional[Dict[str, Any]], proc: Optional[Dict[str, Any]]) -> bool:
        path, name = (file_info or {}).get("path", ""), (proc or {}).get("name", "")
        return any((not e.get("path") or fnmatchcase(path, str(e["path"]))) and (not e.get("process") or fnmatchcase(name, str(e["process"])))
                   for e in self.accepted)

    def _report(self, file_info: Optional[Dict[str, Any]], proc: Optional[Dict[str, Any]], hits: List[RuleHit],
                ptraced: List[Dict[str, Any]], source: str) -> str:
        """Severity of the alert, "" if there is none."""
        score, severity = self._severity(hits)
        if SEV_ORDER[severity] < SEV_ORDER[self.severity_threshold]:
            return ""
        if self._is_accepted(file_info, proc):
            self.stats.accept()
            return severity
        with self.emit_lock:
            if not self._rate_allow():
                return severity
            proc = {k: v for k, v in proc.items() if not k.startswith("_")} if proc else None
            event: Dict[str, Any] = {
                "time":       now_ts(),
                "app":        APP_NAME,
                "version":    VERSION,
                "host": {
                    "uname":    uname_str(),
                    "hostname": hostname(),
                    "uid":      os.getuid(),
                    "euid":     os.geteuid(),
                },
                "file":       file_info,
                "process":    proc,
                "procfs":     {"event": source},
                "ptrace":     ptraced,
                "detections": [h.as_dict() for h in hits],
                "score":      score,
                "severity":   severity,
                "confidence": confidence_from_hits(hits),
                "mode":       "DEFENSIVE" if self.defensive_mode else "MONITOR",
                "dry_run":    self.dry_run,
                "action":     {"taken": []},
            }
            # first act, so that every record says what was done
            if self.defensive_mode and severity == "CRITICAL":
                self._defensive_actions(event)
            self.stats.record(severity, (file_info or {}).get("path"), (proc or {}).get("pid"))
            self.events.append(event)
            del self.events[:-KEEP_EVENTS]
            self._emit(event)
        return severity

    # ── Emit ──

    def _emit(self, ev: Dict[str, Any]) -> None:
        print_alert(ev, quiet=self.quiet)
        proc = ev["process"] or {}
        if self.out_cfg.use_log:
            line = (f"[{ev['time']}] {ev['severity']}"
                    f" (score={ev['score']}, conf={ev['confidence']})"
                    f" | File={(ev['file'] or {}).get('path')}"
                    f" | PID={proc.get('pid')} {proc.get('name', '')}"
                    f" | {', '.join(d['rule'] for d in ev['detections'])}")
            if ev["action"]["taken"]:
                line += f" | {', '.join(ev['action']['taken'])}"
            atomic_append(self.out_cfg.log_path, "".join(c if c.isprintable() else "?" for c in line))
        if self.out_cfg.use_jsonl:
            atomic_append(self.out_cfg.jsonl_path, json.dumps(ev, ensure_ascii=False))
        if self.db:
            self.db.insert_event(ev)
        if self.syslog_emitter:
            self.syslog_emitter.emit(ev)

    # ── Defensive actions ──

    def _defensive_actions(self, ev: Dict[str, Any]) -> None:
        taken: List[str] = ev["action"]["taken"]
        proc  = ev["process"] or {}
        pid   = proc.get("pid")
        fpath = (ev["file"] or {}).get("path")

        if self.kill_on_critical and isinstance(pid, int) and pid > 1:
            # not the wrong one: the number may belong to another process by now
            now = process_info(pid)
            if pid in (os.getpid(), os.getppid()) or not now or now["create_time"] != proc["create_time"]:
                taken.append(f"kill(skipped):pid={pid}")
            elif self.dry_run:
                taken.append(f"kill(dry-run):pid={pid}")
            else:
                try:
                    os.kill(pid, signal.SIGTERM)
                    taken.append(f"kill:pid={pid}")
                    self.stats.record_action("kill")
                except OSError as exc:
                    taken.append(f"kill(failed):pid={pid} {exc.strerror}")

        if self.quarantine_on_critical and fpath:
            base  = f"{os.path.basename(fpath)}.{datetime.now().strftime('%Y%m%d%H%M%S')}"
            qpath, n = os.path.join(self.quarantine_dir, f"{base}.quarantine"), 1
            while os.path.lexists(qpath):
                n += 1
                qpath = os.path.join(self.quarantine_dir, f"{base}_{n}.quarantine")
            if self.dry_run:
                taken.append(f"quarantine(dry-run):{qpath}")
                return
            try:
                safe_mkdir(self.quarantine_dir)
                shutil.move(fpath, qpath)
                os.chmod(qpath, 0o400)
                taken.append(f"quarantine:{qpath}")
                self.stats.record_action("quarantine")
            except OSError as exc:
                taken.append(f"quarantine(failed):{exc.strerror or exc}")
