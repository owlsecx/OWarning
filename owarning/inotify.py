

from __future__ import annotations
from .deps import Dict, List, ctypes, errno, os, queue, select, threading
from .ui import C, color
from .ui_primitives import err, warn

# ───────────────────────────────────────────────────────────────────
#   INOTIFY WATCHER
# ───────────────────────────────────────────────────────────────────

_libc_path = ctypes.util.find_library("c")
if not _libc_path:
    raise SystemExit(color("  [✘] libc not found — cannot initialize inotify.", C.RED))
_libc = ctypes.CDLL(_libc_path, use_errno=True)

IN_MODIFY      = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO    = 0x00000080
IN_CREATE      = 0x00000100
IN_DELETE      = 0x00000200
IN_ISDIR       = 0x40000000
IN_Q_OVERFLOW  = 0x00004000
IN_IGNORED     = 0x00008000
INOTIFY_MASK   = (IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_TO
                  | IN_MODIFY)

class _InotifyEvent(ctypes.Structure):
    _fields_ = [
        ("wd",     ctypes.c_int),
        ("mask",   ctypes.c_uint32),
        ("cookie", ctypes.c_uint32),
        ("len",    ctypes.c_uint32),
    ]

_libc.inotify_init1.argtypes     = [ctypes.c_int]
_libc.inotify_init1.restype      = ctypes.c_int
_libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
_libc.inotify_add_watch.restype  = ctypes.c_int
_libc.inotify_rm_watch.argtypes  = [ctypes.c_int, ctypes.c_int]
_libc.inotify_rm_watch.restype   = ctypes.c_int

class DirectoryWatcher(threading.Thread):
    """Watches the folders and everything below them."""

    def __init__(self, dirs: List[str], out_q: queue.Queue, skip: List[str]) -> None:
        super().__init__(daemon=True, name="inotify-watcher")
        self.dirs      = [d for d in dirs if os.path.isdir(d)]
        self.skip      = [d.rstrip("/") for d in skip]
        self.out_q     = out_q
        self.done      = threading.Event()
        self.ready     = threading.Event()
        self.fd        = -1
        self.failed    = 0
        self.wd_to_dir: Dict[int, str] = {}

    def stop(self) -> None:
        self.done.set()

    def _add(self, top: str, report: bool) -> None:
        """Watch a folder tree. In one that appeared just now files may exist already."""
        for folder, _dirs, files in os.walk(top):
            if any(folder == s or folder.startswith(s + "/") for s in self.skip):
                _dirs.clear()
                continue
            wd = _libc.inotify_add_watch(self.fd, os.fsencode(folder), INOTIFY_MASK)
            if wd >= 0:
                self.wd_to_dir[wd] = folder
            elif ctypes.get_errno() not in (errno.ENOENT, errno.ENOTDIR):
                self.failed += 1
                if self.failed == 1:
                    limit = ctypes.get_errno() == errno.ENOSPC
                    warn(f"not watched: {folder} ({'limit fs.inotify.max_user_watches reached' if limit else os.strerror(ctypes.get_errno())})")
            if report:
                for name in files:
                    self.out_q.put({"mask": IN_MOVED_TO, "path": os.path.join(folder, name)})

    def run(self) -> None:
        self.fd = _libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            err(f"inotify_init1 failed: {os.strerror(ctypes.get_errno())}")
            self.ready.set()
            return
        for d in self.dirs:
            self._add(d, False)
        self.ready.set()
        while not self.done.is_set():
            if select.select([self.fd], [], [], 0.3)[0]:
                try:
                    self._parse(os.read(self.fd, 128 * 1024))
                except BlockingIOError:
                    continue
        os.close(self.fd)

    def _parse(self, data: bytes) -> None:
        size = ctypes.sizeof(_InotifyEvent)
        i = 0
        while i + size <= len(data):
            ev = _InotifyEvent.from_buffer_copy(data, i)
            name = data[i + size:i + size + ev.len].split(b"\x00", 1)[0]
            i += size + ev.len
            if ev.mask & IN_Q_OVERFLOW:
                warn("too many changes at once: some were not seen, looking at all recent files")
                for d in self.dirs:
                    self._add(d, True)
                continue
            if ev.mask & IN_IGNORED:
                self.wd_to_dir.pop(ev.wd, None)
                continue
            folder = self.wd_to_dir.get(ev.wd, "")
            if not folder or not name:
                continue
            path = os.path.join(folder, os.fsdecode(name))
            if ev.mask & IN_ISDIR:
                if ev.mask & (IN_CREATE | IN_MOVED_TO):
                    self._add(path, True)
            else:
                self.out_q.put({"mask": int(ev.mask), "path": path})
