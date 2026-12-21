

from __future__ import annotations
from .deps import Any, datetime
from .ui import C, color

# ───────────────────────────────────────────────────────────────────
#   UI PRIMITIVES
# ───────────────────────────────────────────────────────────────────

def print_header(title: str) -> None:
    print()
    print(color("╔" + "═" * 60 + "╗", C.CYAN))
    print(color("║  ", C.CYAN) + color(title, C.BOLD + C.WHITE) +
          " " * max(0, 58 - len(title)) + color("║", C.CYAN))
    print(color("╚" + "═" * 60 + "╝", C.CYAN))

def section(title: str) -> None:
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 26, val_color: str = None) -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str) -> None:
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str) -> None:
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str) -> None:
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def sep() -> None:
    print(color("─" * 64, C.CYAN))

def now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def now_short() -> str:
    return datetime.now().strftime("%H:%M:%S")
