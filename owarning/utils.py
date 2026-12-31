

from __future__ import annotations
from .deps import Any, Optional, hashlib, json, os
from .ui_primitives import err

# ───────────────────────────────────────────────────────────────────
#   UTILITIES
# ───────────────────────────────────────────────────────────────────

def base_dir() -> str:
    # package layout: default output/quarantine/config live in the working directory
    return os.getcwd()

def abs_path(name: str, base: Optional[str] = None) -> str:
    b = base or base_dir()
    if os.path.isabs(name):
        return name
    return os.path.join(b, name)

def safe_mkdir(p: str) -> None:
    os.makedirs(p, mode=0o700, exist_ok=True)

def atomic_append(path: str, line: str) -> None:
    try:
        # alerts name secrets and where they lie: only for the owner
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as f:
            f.write(line + "\n")
    except OSError as exc:
        err(f"not written to {path}: {exc}")

def load_json(path: str) -> dict:
    """Raises OSError or ValueError with the reason."""
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("an object with settings is expected")
    return data

def sha256_partial(path: str, max_bytes: int) -> Optional[str]:
    """Digest of the first max_bytes, which is the whole file if it is not larger."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            remaining = max_bytes
            while remaining > 0:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest()
    except OSError:
        return None

def normalize_path(p: str) -> str:
    try:
        return os.path.abspath(p)
    except Exception:
        return p

def to_bool(x: Any) -> bool:
    if isinstance(x, bool):
        return x
    if isinstance(x, str):
        return x.strip().lower() in ("1", "true", "yes", "y", "on")
    if isinstance(x, (int, float)):
        return x != 0
    return False

def uname_str() -> str:
    try:
        u = os.uname()
        return f"{u.sysname} {u.nodename} {u.release}"
    except Exception:
        return "linux"

def hostname() -> str:
    try:
        import socket
        return socket.gethostname()
    except Exception:
        return "unknown"

def format_bytes(b: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"

def format_uptime(seconds: int) -> str:
    hh, rem = divmod(seconds, 3600)
    mm, ss  = divmod(rem, 60)
    return f"{hh:02d}:{mm:02d}:{ss:02d}"
