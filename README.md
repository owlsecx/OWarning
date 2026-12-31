<h1 align="center">🦉 OWarning</h1>

<p align="center"><b>Credential Dumping Early Warning</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OWarning/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OWarning is an EDR-lite credential-dumping early-warning tool for Debian-based Linux. It watches the filesystem with inotify, scans running processes, correlates ptrace / TracerPid activity and monitors access to /proc memory, then scores each event and raises LOW to CRITICAL alerts. Alerts can be written as a plain log, JSON-Lines or SQLite, sent to syslog, or followed on a live summary dashboard.

---

## ✨ Features

- Real-time filesystem monitoring with inotify, subfolders included; a dump that is still being written is looked at again at every interval
- Detection rules for dump filenames (core, dump, shadow, lsass), dump extensions (.dmp, .core, .raw, .mem, .snapshot), unusually large files and staging directories (/tmp, /var/tmp, /dev/shm)
- Process scanning for known dumper tools, suspicious command lines (gdb -p, gcore, dd if=/proc) and shell or interpreter parent chains, also when no file is written. A command that runs shorter than `--interval` can be missed
- ptrace / TracerPid correlation and /proc/<pid>/mem or kcore access monitoring
- File-to-process correlation and sensitive target awareness (sshd, login, gnome-keyring)
- Weighted scoring with LOW, MEDIUM, HIGH and CRITICAL severity and a configurable --threshold
- Output as plain-text log, JSON-Lines, SQLite or a self-contained HTML page of the session (--output-format, --output-dir) and optional syslog
- Defensive mode with dry-run by default, live summary dashboard, JSON config file with a list of accepted alerts, and a --self-test that tries the detector in a temporary folder

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only
- Root (or CAP_SYS_PTRACE) for full detection

## 📥 Install

```bash
git clone https://github.com/owlsecx/OWarning.git
cd OWarning
pip install .          # installs the `OWarning` command
# or run it without installing:
python3 -m owarning
```

## 🚀 Usage

```bash
sudo OWarning
sudo OWarning --threshold HIGH --output-dir /var/log/owarning --syslog
sudo OWarning --watch /srv/uploads --summary
OWarning --export-config
OWarning --self-test
OWarning --help

# without installing:
python3 -m owarning --help
```

XX

A Python package (`owarning/`): `alerts`, `banner`, `config`, `dashboard`, `deps`, `detector`, `entry_point`, `help`, `html_report`, `htmlkit`, `inotify`, `interrupt`, `metadata`, `output`, `process_helpers`, `rules`, `scoring`, `severity`, `startup_print`, `stats`, `storage`, `syslog`, `ui`, `ui_primitives`, `utils`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OWarning/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
