"""Bounded workbench log reads and process admission."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import errno
from hashlib import sha256
import os
from pathlib import Path
from typing import BinaryIO

from tripwire.audit_chain import _MAX_JSONL_RECORD_BYTES


LOG_CHUNK_BYTES = 64 * 1024
MAX_EVENT_RECORD_BYTES = _MAX_JSONL_RECORD_BYTES
_GENERATION_BYTES = 128


def _canonical_workbench_lock_dir() -> Path:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        csidl_local_appdata = 0x001C
        buf = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
        shell32 = ctypes.WinDLL("shell32")
        shell32.SHGetFolderPathW.argtypes = [
            wintypes.HWND,
            ctypes.c_int,
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
        ]
        shell32.SHGetFolderPathW.restype = ctypes.c_long
        hr = shell32.SHGetFolderPathW(None, csidl_local_appdata, None, 0, buf)
        if hr == 0 and buf.value:
            lock_dir = Path(buf.value) / "mora" / "locks"
        else:
            lock_dir = Path.home() / ".mora" / "locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        return lock_dir

    import pwd

    try:
        home_dir = Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        home_dir = Path.home()
    mora_dir = home_dir / ".mora"
    mora_dir.mkdir(mode=0o700, exist_ok=True)
    lock_dir = mora_dir / "locks"
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    return lock_dir


def _workbench_lock_path(log_path: Path) -> Path:
    ledger = log_path.resolve()
    runtime = _canonical_workbench_lock_dir()
    identity = os.path.normcase(str(ledger))
    digest = sha256(os.fsencode(identity)).hexdigest()
    return runtime / f".mora_workbench-{digest}.lock"


@contextmanager
def single_workbench_worker(log_path: Path) -> Iterator[None]:
    """Hold the ledger's Workbench lock for the lifetime of one server worker."""
    path = _workbench_lock_path(log_path)
    with path.open("a+b") as lock:
        fd = lock.fileno()
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise RuntimeError("The Workbench requires one worker per event log") from exc
        # Closing the descriptor releases the lock, including after process exit.
        yield


def recent_records(path: Path, *, max_bytes: int, max_records: int) -> Iterator[bytes]:
    """Read newest records first and stop once the caller has enough, or bounds are met."""
    try:
        with path.open("rb") as stream:
            yield from recent_stream_records(stream, max_bytes=max_bytes, max_records=max_records)
    except OSError:
        return


def recent_stream_records(
    stream: BinaryIO, *, max_bytes: int, max_records: int, clipped: bool = False,
) -> Iterator[bytes]:
    """Read bounded recent records from a seekable stream or a captured tail."""
    if max_records <= 0 or max_bytes <= 0:
        return
    cursor = stream.seek(0, os.SEEK_END)
    start = max(0, cursor - max_bytes)
    count = 0
    pieces: list[bytes] = []
    length = 0
    for _ in range((cursor - start + LOG_CHUNK_BYTES - 1) // LOG_CHUNK_BYTES):
        end = cursor
        cursor = max(start, end - LOG_CHUNK_BYTES)
        stream.seek(cursor)
        chunk = stream.read(end - cursor)
        if len(chunk) != end - cursor:
            return
        for index, part in enumerate(reversed(chunk.split(b"\n"))):
            if index:
                if 0 < length <= MAX_EVENT_RECORD_BYTES:
                    yield b"".join(reversed(pieces))
                if length:
                    count += 1
                    if count >= max_records:
                        return
                pieces.clear()
                length = 0
            length += len(part)
            if length <= MAX_EVENT_RECORD_BYTES:
                pieces.append(part)
            else:
                pieces.clear()
    if start == 0 and not clipped and 0 < length <= MAX_EVENT_RECORD_BYTES:
        yield b"".join(reversed(pieces))


class EventLogTail:
    """Keep a byte cursor and bounded pending record while polling a growing log."""

    def __init__(self, path: Path, *, replay: bool = False) -> None:
        self.path = path
        self.offset = 0
        self.partial = bytearray()
        self._discard_partial = False
        self._identity: tuple[int, int] | None = None
        self._prefix = b""
        self._cursor_bytes = b""
        if not replay:
            try:
                with self.path.open("rb") as stream:
                    info = os.fstat(stream.fileno())
                    self._identity = info.st_dev, info.st_ino
                    self._prefix = stream.read(_GENERATION_BYTES)
                    self.offset = info.st_size
                    self._cursor_bytes = self._bytes_before_cursor(stream)
                    self._discard_partial = bool(self._cursor_bytes and not self._cursor_bytes.endswith(b"\n"))
            except OSError:
                pass

    def _bytes_before_cursor(self, stream: BinaryIO) -> bytes:
        length = min(self.offset, _GENERATION_BYTES)
        stream.seek(self.offset - length)
        return stream.read(length)

    def _reset(self) -> None:
        self.offset = 0
        self.partial.clear()
        self._discard_partial = False
        self._identity = None
        self._prefix = b""
        self._cursor_bytes = b""

    def poll(self) -> list[bytes]:
        """Read at most one chunk and skip oversized lines until their newline."""
        try:
            with self.path.open("rb") as stream:
                info = os.fstat(stream.fileno())
                identity = info.st_dev, info.st_ino
                prefix = stream.read(_GENERATION_BYTES)
                # Guard against reused file IDs and truncate-and-regrow between polls.
                if (
                    identity != self._identity or info.st_size < self.offset
                    or not prefix.startswith(self._prefix)
                    or self._bytes_before_cursor(stream) != self._cursor_bytes
                ):
                    self._reset()
                self._identity = identity
                self._prefix = prefix
                stream.seek(self.offset)
                chunk = stream.read(LOG_CHUNK_BYTES)
                self.offset += len(chunk)
                if chunk:
                    self._cursor_bytes = self._bytes_before_cursor(stream)
        except FileNotFoundError:
            self._reset()
            return []
        except OSError:
            return []

        parts = chunk.split(b"\n")
        records = []
        for index, part in enumerate(parts):
            if not self._discard_partial:
                if len(self.partial) + len(part) <= MAX_EVENT_RECORD_BYTES:
                    self.partial.extend(part)
                else:
                    self.partial.clear()
                    self._discard_partial = True
            if index < len(parts) - 1:
                if self.partial:
                    records.append(bytes(self.partial))
                    self.partial.clear()
                self._discard_partial = False
        return records
