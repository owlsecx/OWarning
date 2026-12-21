

from __future__ import annotations
from .deps import Any, Dict, List, os, psutil

# ───────────────────────────────────────────────────────────────────
#   PROCESS HELPERS
# ───────────────────────────────────────────────────────────────────

def collect_process_snapshot() -> Dict[int, Dict[str, Any]]:
    procs: Dict[int, Dict[str, Any]] = {}
    if psutil is None:
        return procs
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
    for p in psutil.process_iter(attrs=attrs):
        try:
            info = p.info
            pid  = int(info.get("pid") or 0)
            if pid <= 0:
                continue
            procs[pid] = {
                "pid":         pid,
                "ppid":        int(info.get("ppid") or 0),
                "name":        (info.get("name") or "")[:260],
                "exe":         (info.get("exe")  or "")[:2048],
                "cmdline":     " ".join(info.get("cmdline") or [])[:8192],
                "user":        (info.get("username") or "")[:260],
                "create_time": float(info.get("create_time") or 0.0),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception:
            continue
    return procs

def get_open_files_by_pid(pid: int) -> List[str]:
    if psutil is None:
        return []
    try:
        p     = psutil.Process(pid)
        files = []
        for f in p.open_files():
            if f and f.path:
                files.append(f.path)
        return files
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []
    except Exception:
        return []

def read_tracer_pid(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("TracerPid:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
    except OSError:
        pass
    return 0

def read_comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read().strip()
    except OSError:
        return ""

def is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def read_proc_environ(pid: int) -> Dict[str, str]:
    """Read /proc/<pid>/environ — useful for detecting credential env vars."""
    result: Dict[str, str] = {}
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            raw = fh.read(4096)
        for kv in raw.split(b"\x00"):
            if b"=" in kv:
                k, _, v = kv.partition(b"=")
                result[k.decode(errors="ignore")] = v.decode(errors="ignore")
    except OSError:
        pass
    return result

CRED_ENV_KEYS = frozenset({
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN", "GITLAB_TOKEN", "KUBECONFIG",
})

def check_cred_env(pid: int) -> bool:
    env = read_proc_environ(pid)
    return any(k.upper() in CRED_ENV_KEYS for k in env)
