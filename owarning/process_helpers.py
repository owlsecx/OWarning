from __future__ import annotations

from .deps import Any, Dict, List, os, pwd
#   PROCESS HELPERS  (read straight from /proc)

def _read(path: str, size: int = 65536) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""

def _boot_time() -> float:
    for line in _read("/proc/stat", 1 << 20).splitlines():
        if line.startswith(b"btime"):
            return float(line.split()[1])
    return 0.0

_BOOT = _boot_time()

_TICK = os.sysconf("SC_CLK_TCK") or 100

def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)

def process_info(pid: int) -> Dict[str, Any]:
    """Empty if the process is gone."""
    raw = _read(f"/proc/{pid}/stat").decode("utf-8", "replace")
    if ")" not in raw:
        return {}
    comm, rest = raw[raw.index("(") + 1:raw.rindex(")")], raw[raw.rindex(")") + 2:].split()
    argv = _read(f"/proc/{pid}/cmdline").decode("utf-8", "replace").rstrip("\0").split("\0")
    # the kernel keeps 15 characters of a name
    first = os.path.basename(argv[0])
    name  = first if len(comm) == 15 and first.startswith(comm) else comm
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    try:
        owner = _user(os.stat(f"/proc/{pid}").st_uid)
    except OSError:
        return {}
    return {
        "pid":         pid,
        "ppid":        int(rest[1]),
        "name":        name,
        "exe":         exe,
        "cmdline":     " ".join(argv),
        "user":        owner,
        "create_time": round(_BOOT + int(rest[19]) / _TICK, 2),
    }

def collect_process_snapshot() -> Dict[int, Dict[str, Any]]:
    procs = (process_info(int(d)) for d in os.listdir("/proc") if d.isdigit())
    return {p["pid"]: p for p in procs if p}

def get_open_files_by_pid(pid: int) -> List[str]:
    files = []
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if target.startswith("/"):
                files.append(target)
    except OSError:
        pass
    return files

def read_tracer_pid(pid: int) -> int:
    for line in _read(f"/proc/{pid}/status").splitlines():
        if line.startswith(b"TracerPid:"):
            return int(line.split()[1])
    return 0

CRED_ENV_KEYS = frozenset({
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN", "GITLAB_TOKEN",
})

def check_cred_env(pid: int) -> bool:
    keys = (kv.split(b"=")[0].decode("utf-8", "replace").upper() for kv in _read(f"/proc/{pid}/environ", 1 << 20).split(b"\0"))
    return any(k in CRED_ENV_KEYS for k in keys)
