

from __future__ import annotations
from .deps import Any, Dict, List, date, re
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
        "whitelist_dirs":          [],
        "accepted":                [],
        "watch_dirs":              watch_dirs,
        "proc_indicators":         DEFAULT_PROC_INDICATORS,
        "cmdline_patterns":        DEFAULT_CMDLINE_PATTERNS,
        "sensitive_process_names": DEFAULT_SENSITIVE_PROCESS_NAMES,
        "sensitive_files":         DEFAULT_SENSITIVE_FILES,
        "procfs_watch":            True,
        "max_events_per_min":      180,
        "summary_interval":        5.0,
    }

def check_config(cfg: Dict[str, Any], user: Dict[str, Any]) -> List[str]:
    """What is wrong with the settings; a wrong one must not be ignored."""
    wrong = [f"unknown setting: {k}" for k in user if k not in cfg and k not in ("quiet", "ignore_small_files")]
    merged = {**cfg, **user}
    if str(merged["severity_threshold"]).upper().strip() not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        wrong.append(f"severity_threshold must be LOW, MEDIUM, HIGH or CRITICAL, not {merged['severity_threshold']}")
    for key in ("scan_interval", "ptrace_scan_interval", "summary_interval", "min_size_bytes", "hash_max_bytes", "max_events_per_min"):
        if isinstance(merged[key], bool) or not isinstance(merged[key], (int, float)) or not merged[key] > 0:
            wrong.append(f"{key} must be a number above 0")
    for key in ("watch_dirs", "whitelist_dirs", "proc_indicators", "cmdline_patterns", "sensitive_process_names", "sensitive_files"):
        if not isinstance(merged[key], list) or not all(isinstance(x, str) for x in merged[key]):
            wrong.append(f"{key} must be a list of texts")
    if not isinstance(merged["quarantine_dir"], str) or not merged["quarantine_dir"]:
        wrong.append("quarantine_dir must be a folder")
    for pattern in merged["cmdline_patterns"] if isinstance(merged["cmdline_patterns"], list) else []:
        try:
            re.compile(str(pattern))
        except re.error as e:
            wrong.append(f"cmdline_patterns: {pattern}: {e}")
    entries = merged["accepted"]
    if not isinstance(entries, list):
        wrong.append("accepted must be a list")
        entries = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict) or not str(e.get("reason") or "").strip() or not (e.get("path") or e.get("process")):
            wrong.append(f'accepted entry {n} needs "reason" and "path" or "process"')
        elif e.get("expires"):
            try:
                date.fromisoformat(str(e["expires"]))
            except ValueError:
                wrong.append(f"accepted entry {n}: expires must be a date like 2027-06-30")
    return wrong
