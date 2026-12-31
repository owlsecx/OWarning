

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ╔══════════════════════════════════════════════════════════════════╗
# ║   Tool       : OWarning — Credential Dumping Early Warning      ║
# ║   Category   : OForensics / EDR-Lite                            ║
# ║   Purpose    : File + Process + ptrace/TracerPid correlation    ║
# ║   Platform   : Debian GNU/Linux (and derivatives)               ║
# ║   Developer  : khaled.s.haddad                                  ║
# ║   Website    : owlsec.org                                       ║
# ║   Version    : 2.0.0                                            ║
# ║   Year       : 2026                                             ║
# ╚══════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import argparse
import contextlib
import ctypes
import ctypes.util
import errno
import pwd
import select
import stat
import tempfile
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import sqlite3
import sys
import syslog
import threading
import time
from collections import OrderedDict
from datetime import date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# ───────────────────────────────────────────────────────────────────
