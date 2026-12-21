

from __future__ import annotations
from .deps import Dict, List, ctypes, os, queue, threading, time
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
                  | IN_MODIFY | IN_DELETE)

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
    def __init__(self, dirs: List[str], out_q: queue.Queue) -> None:
        super().__init__(daemon=True, name="inotify-watcher")
        self.dirs      = [d for d in dirs if os.path.isdir(d)]
        self.out_q     = out_q
        self._stop     = threading.Event()
        self.fd        = -1
        self.wd_to_dir: Dict[int, str] = {}

    def stop(self) -> None:
        self._stop.set()
        try:
            if self.fd >= 0:
                os.close(self.fd)
        except OSError:
            pass

    def run(self) -> None:
        self.fd = _libc.inotify_init1(os.O_NONBLOCK)
        if self.fd < 0:
            err(f"inotify_init1 failed (errno={ctypes.get_errno()})")
            return
        for d in self.dirs:
            wd = _libc.inotify_add_watch(self.fd, d.encode(), INOTIFY_MASK)
            if wd >= 0:
                self.wd_to_dir[wd] = d
            else:
                warn(f"inotify_add_watch failed for {d}")

        bufsize = 128 * 1024
        ev_size = ctypes.sizeof(_InotifyEvent)
        while not self._stop.is_set():
            try:
                data = os.read(self.fd, bufsize)
                if data:
                    self._parse(data, ev_size)
                else:
                    time.sleep(0.02)
            except BlockingIOError:
                time.sleep(0.02)
            except OSError:
                if not self._stop.is_set():
                    time.sleep(0.1)

    def _parse(self, data: bytes, ev_size: int) -> None:
        i = 0
        while i + ev_size <= len(data):
            ev = _InotifyEvent.from_buffer_copy(data, i)
            i += ev_size
            name = b""
            if ev.len > 0 and i + ev.len <= len(data):
                name = data[i : i + ev.len].split(b"\x00", 1)[0]
                i += ev.len
            if ev.mask & IN_ISDIR:
                continue
            d = self.wd_to_dir.get(ev.wd, "")
            if not d or not name:
                continue
            path = os.path.join(d, name.decode(errors="ignore"))
            self.out_q.put({
                "time": time.time(),
                "mask": int(ev.mask),
                "path": path,
            })
