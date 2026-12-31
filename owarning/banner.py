

from __future__ import annotations
from .metadata import VERSION
from .ui import C, color

# ───────────────────────────────────────────────────────────────────
#   BANNER
# ───────────────────────────────────────────────────────────────────

def banner() -> None:
    print(color(r"""
  ██████╗ ██╗    ██╗ █████╗ ██████╗ ███╗   ██╗██╗███╗   ██╗ ██████╗
 ██╔═══██╗██║    ██║██╔══██╗██╔══██╗████╗  ██║██║████╗  ██║██╔════╝
 ██║   ██║██║ █╗ ██║███████║██████╔╝██╔██╗ ██║██║██╔██╗ ██║██║  ███╗
 ██║   ██║██║███╗██║██╔══██║██╔══██╗██║╚██╗██║██║██║╚██╗██║██║   ██║
 ╚██████╔╝╚███╔███╔╝██║  ██║██║  ██║██║ ╚████║██║██║ ╚████║╚██████╔╝
  ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝ ╚═════╝
""", C.CYAN))
    print(color("  ╔══════════════════════════════════════════════════════════╗", C.CYAN))
    print(color("  ║", C.CYAN) +
          color("   Credential Dumping Early Warning  ", C.BOLD + C.WHITE) +
          color(VERSION, C.MAGENTA + C.BOLD) +
          color("  │  owlsec.org  ", C.DIM + C.CYAN) +
          color("║", C.CYAN))
    print(color("  ║", C.CYAN) +
          color("   EDR-Lite · inotify · ptrace · /proc Correlation          ", C.DIM + C.WHITE) +
          color("║", C.CYAN))
    print(color("  ║", C.CYAN) +
          color("   Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   Platform : ", C.DIM) + color("Debian GNU/Linux", C.GREEN) +
          color("              ║", C.CYAN))
    print(color("  ╚══════════════════════════════════════════════════════════╝", C.CYAN))
    print()
