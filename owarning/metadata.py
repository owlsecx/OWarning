

from __future__ import annotations
from .deps import re

# ───────────────────────────────────────────────────────────────────
#   APP METADATA / DEFAULT CONSTANTS
# ───────────────────────────────────────────────────────────────────

APP_NAME  = "OWarning"
VERSION   = "v1.0"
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

DUMP_FILENAME_RE = re.compile(
    r"(?i)(core(\.\d+)?|gcore|dump|mem|memory|creds?|shadow|keyring"
    r"|secrets?|lsass|ntds|sam|security|credential|vault|passw)",
    re.IGNORECASE,
)
DUMP_EXT_RE = re.compile(
    r"(?i)\.(dmp|core|bin|raw|img|mem|snapshot|krb|ccache|keytab)$"
)

DEFAULT_PROC_INDICATORS = [
    "gdb", "gcore", "strace", "ltrace", "perf", "dd", "cp", "cat",
    "python", "python3", "perl", "ruby", "bash", "sh", "zsh", "fish",
    "busybox", "mimikatz", "pypykatz", "secretsdump", "impacket",
    "procdump", "volatility",
]

DEFAULT_CMDLINE_PATTERNS = [
    r"gdb\s+.*-p\s+\d+",
    r"gcore\s+(-o\s+\S+\s+)?\d+",
    r"dd\s+if=/proc/\d+/(mem|kcore)",
    r"cat\s+/proc/\d+/(mem|maps)",
    r"cp\s+/proc/\d+/(mem|maps)",
    r"tar\s+.*(/etc/shadow|/etc/gshadow|/etc/passwd)",
    r"scp\s+.*(/etc/shadow|/etc/gshadow)",
    r"rsync\s+.*(/etc/shadow|/etc/gshadow)",
    r"sudo\s+.*(gdb|gcore|dd|cat)\b",
    r"python[23]?\s+.*pypykatz",
    r"secretsdump",
    r"impacket",
    r"volatility",
    r"procdump",
    r"openssl\s+(enc|dgst).*(/proc/\d+|/etc/shadow)",
]
