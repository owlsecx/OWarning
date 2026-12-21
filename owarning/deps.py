

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ╔══════════════════════════════════════════════════════════════════╗
# ║   Tool       : OWarning — Credential Dumping Early Warning      ║
# ║   Category   : OForensics / EDR-Lite                            ║
# ║   Purpose    : File + Process + ptrace/TracerPid correlation    ║
# ║   Platform   : Debian GNU/Linux (and derivatives)               ║
# ║   Developer  : khaled.s.haddad                                  ║
# ║   Website    : owlsec.org                                       ║
# ║   Version    : v1.0                                             ║
# ║   Year       : 2026                                             ║
# ╚══════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import errno
import hashlib
import json
import logging
import os
import queue
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import syslog
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ───────────────────────────────────────────────────────────────────
#   OPTIONAL PSUTIL
# ───────────────────────────────────────────────────────────────────

try:
    import psutil  # type: ignore
    PSUTIL_VERSION = getattr(psutil, "__version__", "?")
except ImportError:
    psutil = None
    PSUTIL_VERSION = None
