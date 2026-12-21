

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
    os.makedirs(p, exist_ok=True)

def atomic_append(path: str, line: str) -> None:
    safe_mkdir(os.path.dirname(os.path.abspath(path)))
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as exc:
        err(f"atomic_append failed [{path}]: {exc}")

def load_json(path: str) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as exc:
        err(f"Config JSON parse error in {path}: {exc}")
        return None

def sha256_partial(path: str, max_bytes: int) -> Optional[str]:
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

def format_bytes(b: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024:
            return f"{b:.1f} {unit}"
        b //= 1024
    return f"{b} PB"

def format_uptime(seconds: int) -> str:
    hh, rem = divmod(seconds, 3600)
    mm, ss  = divmod(rem, 60)
    return f"{hh:02d}:{mm:02d}:{ss:02d}"
