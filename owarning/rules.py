

from __future__ import annotations
from .deps import Any, Dict, List, Optional, os, re
from .metadata import DEFAULT_CMDLINE_PATTERNS, DEFAULT_HASH_MAX_BYTES, DEFAULT_MIN_SIZE_BYTES, DEFAULT_PROC_INDICATORS, DEFAULT_SENSITIVE_FILES, DEFAULT_SENSITIVE_PROCESS_NAMES, DUMP_EXT_RE, DUMP_FILENAME_RE
from .process_helpers import check_cred_env, get_open_files_by_pid
from .utils import normalize_path, to_bool

# ───────────────────────────────────────────────────────────────────
#   RULE ENGINE
# ───────────────────────────────────────────────────────────────────

class RuleHit:
    __slots__ = ("rule", "score", "detail")

    def __init__(self, rule: str, score: int, detail: str) -> None:
        self.rule   = rule
        self.score  = score
        self.detail = detail

    def as_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "score": self.score, "detail": self.detail}

class RuleEngine:
    def __init__(self, cfg: Dict[str, Any]) -> None:
        self.cfg             = cfg
        self.proc_indicators = [s.lower() for s in
                                cfg.get("proc_indicators", DEFAULT_PROC_INDICATORS)]
        self.cmd_patterns    = [re.compile(p, re.IGNORECASE)
                                for p in cfg.get("cmdline_patterns",
                                                  DEFAULT_CMDLINE_PATTERNS)]
        self.min_size_bytes  = int(cfg.get("min_size_bytes", DEFAULT_MIN_SIZE_BYTES))
        self.hash_max_bytes  = int(cfg.get("hash_max_bytes", DEFAULT_HASH_MAX_BYTES))
        self.whitelist_dirs  = [normalize_path(p)
                                for p in cfg.get("whitelist_dirs", [])]
        self.sensitive_names = [s.lower() for s in
                                cfg.get("sensitive_process_names",
                                         DEFAULT_SENSITIVE_PROCESS_NAMES)]
        self.sensitive_files = [normalize_path(s)
                                for s in cfg.get("sensitive_files",
                                                   DEFAULT_SENSITIVE_FILES)]
        self.procfs_watch    = to_bool(cfg.get("procfs_watch", True))

    def is_whitelisted(self, path: str) -> bool:
        p = normalize_path(path)
        for w in self.whitelist_dirs:
            if p.startswith(w.rstrip("/") + "/") or p == w:
                return True
        return False

    def score_file(self, file_info: Dict[str, Any]) -> List[RuleHit]:
        hits: List[RuleHit] = []
        path = file_info.get("path") or ""
        name = os.path.basename(path).lower()
        size = int(file_info.get("size") or 0)

        if self.is_whitelisted(path):
            hits.append(RuleHit("WhitelistDir", -999, "Whitelisted directory"))
            return hits

        if DUMP_FILENAME_RE.search(name):
            hits.append(RuleHit("DumpFilenameRule", 35,
                                "Suspicious dump filename pattern"))
        if DUMP_EXT_RE.search(name):
            hits.append(RuleHit("DumpExtRule", 15,
                                "Dump/credential file extension"))

        if size >= 30 * 1024 * 1024:
            hits.append(RuleHit("SizeRule", 25, "Large dump-size file (≥30 MB)"))
        elif size >= self.min_size_bytes:
            hits.append(RuleHit("SizeRule", 10, "File above minimum size threshold"))

        # a temporary folder is a normal place for a file that is only large
        staging = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
        if normalize_path(path).startswith(staging) and any(h.rule != "SizeRule" for h in hits):
            hits.append(RuleHit("StagingDirRule", 10, "Common staging directory"))

        return hits

    def score_process(self, proc_info: Dict[str, Any]) -> List[RuleHit]:
        hits: List[RuleHit] = []
        name = (proc_info.get("name") or "").lower()
        exe  = os.path.basename(proc_info.get("exe") or "").lower()
        cmd  = proc_info.get("cmdline") or ""
        # the program, and the script an interpreter runs
        names = {name, exe} | {os.path.splitext(os.path.basename(w))[0].lower() for w in cmd.split()[:2]}

        for ind in self.proc_indicators:
            if ind in names:
                hits.append(RuleHit("SuspiciousProcessIndicator", 20,
                                    f"Indicator: {ind}"))
                break

        for rx in self.cmd_patterns:
            if rx.search(cmd):
                hits.append(RuleHit("CommandLineRule", 35,
                                    f"Command: {cmd}"))
                break

        ppid = int(proc_info.get("ppid") or 0)
        if hits and ppid > 0 and proc_info.get("_parent_name"):
            pn = str(proc_info["_parent_name"]).lower()
            if pn in ("bash", "sh", "zsh", "fish", "python", "python3",
                      "perl", "ruby", "sudo"):
                hits.append(RuleHit("ParentChainRule", 10,
                                    f"Suspicious parent: {pn}"))

        if name in self.sensitive_names:
            hits.append(RuleHit("SensitiveTargetProcess", 15,
                                "Sensitive target process"))

        return hits

    def correlate_creator(
        self,
        file_path: str,
        proc_snapshot: Dict[int, Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """The process that has the file open, or names it on its command line."""
        fp   = normalize_path(file_path)
        word = re.compile(rf"(?:^|[\s=:,'\"]){re.escape(fp)}(?:$|[\s:,'\"])")
        named = None
        for pid, info in proc_snapshot.items():
            if pid == os.getpid():
                continue
            if fp in get_open_files_by_pid(pid):
                return dict(info)
            if named is None and word.search(info.get("cmdline") or ""):
                named = dict(info)
        # "gcore -o /tmp/core 1234" writes /tmp/core.1234
        stem = re.sub(r"\.\d+$", "", fp)
        if named is None and stem != fp:
            named = next((dict(i) for i in proc_snapshot.values() if re.search(rf"\s{re.escape(stem)}(?:\s|$)", i.get("cmdline") or "")), None)
        return named

    def procfs_indicators_for_pid(self, pid: int) -> List[RuleHit]:
        hits: List[RuleHit] = []
        if not self.procfs_watch or pid <= 0:
            return hits
        opens = get_open_files_by_pid(pid)
        for op in opens:
            if is_memory_file(op, pid):
                hits.append(RuleHit("ProcMemAccess", 45, f"Open: {op}"))
                break
            if re.fullmatch(r"/proc/\d+/maps", op) and op != f"/proc/{pid}/maps":
                hits.append(RuleHit("ProcMapsAccess", 15, f"Open: {op}"))
                break
        for op in opens:
            if normalize_path(op) in self.sensitive_files:
                hits.append(RuleHit("SensitiveFileAccess", 35, f"Open: {op}"))
                break

        # Additional: check for suspicious env vars in this process
        if check_cred_env(pid):
            hits.append(RuleHit("CredentialEnvVar", 20,
                                "Process has credential-like env variable"))
        return hits

def is_memory_file(path: str, pid: int) -> bool:
    """Memory of the kernel or of another process."""
    m = re.fullmatch(r"/proc/(?:(\d+)(?:/task/\d+)?/mem|kcore)", path)
    return bool(m) and m.group(1) != str(pid)
