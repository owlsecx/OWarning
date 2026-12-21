

from __future__ import annotations
from .deps import Any, Dict, List
from .metadata import DEFAULT_CMDLINE_PATTERNS, DEFAULT_EVENT_CORRELATION_WINDOW, DEFAULT_HASH_MAX_BYTES, DEFAULT_MIN_SIZE_BYTES, DEFAULT_PROC_INDICATORS, DEFAULT_PTRACE_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DEFAULT_SENSITIVE_FILES, DEFAULT_SENSITIVE_PROCESS_NAMES
from .utils import abs_path

# ───────────────────────────────────────────────────────────────────
#   CONFIG BUILDER
# ───────────────────────────────────────────────────────────────────

def default_config(watch_dirs: List[str]) -> Dict[str, Any]:
    return {
        "scan_interval":           DEFAULT_SCAN_INTERVAL,
        "ptrace_scan_interval":    DEFAULT_PTRACE_SCAN_INTERVAL,
        "correlation_window_sec":  DEFAULT_EVENT_CORRELATION_WINDOW,
        "min_size_bytes":          DEFAULT_MIN_SIZE_BYTES,
        "hash_max_bytes":          DEFAULT_HASH_MAX_BYTES,
        "hash_files":              True,
        "severity_threshold":      "MEDIUM",
        "defensive_mode":          False,
        "dry_run":                 True,
        "kill_on_critical":        False,
        "quarantine_on_critical":  False,
        "quarantine_dir":          abs_path("quarantine"),
        "ignore_small_files":      True,
        "whitelist_dirs":          [],
        "watch_dirs":              watch_dirs,
        "proc_indicators":         DEFAULT_PROC_INDICATORS,
        "cmdline_patterns":        DEFAULT_CMDLINE_PATTERNS,
        "sensitive_process_names": DEFAULT_SENSITIVE_PROCESS_NAMES,
        "sensitive_files":         DEFAULT_SENSITIVE_FILES,
        "procfs_watch":            True,
        "max_events_per_min":      180,
        "summary_interval":        5.0,
    }
