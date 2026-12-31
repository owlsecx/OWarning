

from __future__ import annotations
from .deps import re

# ───────────────────────────────────────────────────────────────────
#   APP METADATA / DEFAULT CONSTANTS
# ───────────────────────────────────────────────────────────────────

APP_NAME  = "OWarning"
VERSION   = "2.0.0"
DEVELOPER = "khaled.s.haddad"
WEBSITE   = "owlsec.org"

DEFAULT_SCAN_INTERVAL            = 1.0
DEFAULT_PTRACE_SCAN_INTERVAL     = 1.5
DEFAULT_EVENT_CORRELATION_WINDOW = 30
DEFAULT_MIN_SIZE_BYTES           = 1 * 1024 * 1024
DEFAULT_HASH_MAX_BYTES           = 4 * 1024 * 1024

DEFAULT_DB_NAME    = "owarning.db"
DEFAULT_LOG_NAME   = "owarning_alerts.log"
DEFAULT_JSONL_NAME = "owarning_alerts.jsonl"
DEFAULT_CONFIG     = "owarning_config.json"

DEFAULT_WATCH_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]

DEFAULT_SENSITIVE_PROCESS_NAMES = [
    "sshd", "systemd", "login", "gdm", "gdm3", "lightdm",
    "gnome-keyring-daemon", "kwalletd5", "kwalletd", "polkitd",
    "dbus-daemon", "sudo", "su", "pam_unix", "lsass",
    "containerd", "dockerd",
]

DEFAULT_SENSITIVE_FILES = [
    "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers",
    "/etc/sudoers.d", "/root/.ssh/id_rsa", "/root/.ssh/authorized_keys",
]

# whole words of a name: "core.1234", "shadow_copy", not "score" or "sample"
DUMP_FILENAME_RE = re.compile(
    r"(?<![a-z])(g?core(?=$|[._-]?\d|\.dump|\.bak|\.gz|\.xz|\.zst|[._-]\S+\.\d+)|coredump|(?:mini|mem|memory|proc|lsass|heap|cred)?[._-]?dump"
    r"|(?:mem|memory)(?=\.(?:bin|raw|img|dmp|lime))|creds?|credentials?|g?shadow|keyring|secrets?|lsass|ntds"
    r"|(?:sam|security)(?=$|\.(?:save|hive|bak))|vault|passw(?:or)?ds?|passwd)(?![a-z])",
    re.IGNORECASE,
)
DUMP_EXT_RE = re.compile(
    r"(?i)\.(dmp|core|bin|raw|img|mem|snapshot|krb|ccache|keytab)$"
)

# programs made for this; what a shell, cat or python does is told by the command line
DEFAULT_PROC_INDICATORS = [
    "gdb", "gcore", "strace", "ltrace", "perf", "mimikatz", "mimipenguin",
    "pypykatz", "secretsdump", "impacket", "procdump", "volatility", "linpmem", "avml",
]

# the command line starts with the program, whatever folder it is in
_P = r"^(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?"

DEFAULT_CMDLINE_PATTERNS = [
    _P + r"gdb\s+(?:.*\s)?(?:-p\s*|--pid[= ])\d+",
    _P + r"(?:bash |sh |/\S+/bash |/\S+/sh )?(?:\S*/)?gcore\s+(?:.*\s)?\d+",
    _P + r"dd\s+.*if=/proc/(?:\d+/mem|kcore)",
    _P + r"(?:cat|cp|xxd|hexdump|strings)\s+.*/proc/(?:\d+/mem|kcore)\b",
    _P + r"(?:tar|scp|rsync|cp|cat|curl|nc|zip)\s+.*/etc/g?shadow\b",
    _P + r"(?:python[\d.]*\s+)?(?:\S*/)?(?:mimikatz|pypykatz|secretsdump(?:\.py)?|impacket-\S+|procdump\w*|mimipenguin\S*|linpmem\S*|avml)\b",
    _P + r"openssl\s+(?:enc|dgst)\s.*(?:/proc/\d+|/etc/shadow)",
]
