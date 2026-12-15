"""Local, process-wide synchronization ownership for a SQLite archive."""
import errno
import json
import os
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class SyncBusy(RuntimeError):
    """Another thread or process owns this archive's synchronization lock."""


class RequestDeadline(TimeoutError):
    """The total HTTP deadline expired and the request must not be retried."""


def bounded_request(request, seconds):
    """Bound the caller's wait, including OS DNS and multi-address connects.

    The worker may only fetch and parse. The caller owns all database writes.
    """
    done = threading.Event()
    cancelled = threading.Event()
    result = error = None

    def fetch():
        nonlocal result, error
        try:
            result = request(cancelled)
        except BaseException as exc:
            error = exc
        finally:
            done.set()

    deadline = time.monotonic() + seconds
    threading.Thread(target=fetch, daemon=True).start()
    try:
        while not done.is_set():
            check_stop()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RequestDeadline()
            done.wait(min(remaining, 0.25))
        check_stop()
        if error is not None:
            raise error
        return result
    finally:
        cancelled.set()


def response_chunks(response, limit, cancelled):
    read = getattr(response, 'read1', response.read)
    while limit and not cancelled.is_set():
        size = min(32768, limit)
        block = bytearray()
        while len(block) < size and not cancelled.is_set():
            chunk = read(size - len(block))
            if not chunk:
                break
            block.extend(chunk)
        if block:
            yield bytes(block)
        if len(block) < size:
            return
        limit -= size


def error_fields(error):
    return {'error_type': type(error).__name__, 'frames': [
        f'{Path(frame.f_code.co_filename).name}:{line}:{frame.f_code.co_name}'
        for frame, line in traceback.walk_tb(error.__traceback__)
    ]}


def emit(event, *, stream=None):
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    line = json.dumps({'time': stamp, **event})
    stream = sys.stdout if stream is None else stream
    if stream is not None:
        print(line, file=stream, flush=True)
        return
    database = Path(os.environ.get('TC_DB') or Path(__file__).resolve().parent / 'data' / 'intelligence.sqlite3')
    with database.with_name(database.name + '.sync-fallback.jsonl').open('a', encoding='utf-8') as fallback:
        print(line, file=fallback, flush=True)


LOCK = threading.Lock()
_owner = threading.local()


@contextmanager
def guard(database, stop=None):
    path = database.resolve().with_name(database.resolve().name + '.sync.lock')
    if getattr(_owner, 'path', None) == path:
        check_stop()
        yield
        return
    if not LOCK.acquire(blocking=False):
        raise SyncBusy()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Keep the same inode across runs. Closing the descriptor releases the OS
        # lock even when the process is killed. Never unlink the lock file.
        with os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR, 0o600), 'r+b') as stream:
            try:
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise SyncBusy() from None
                raise
            _owner.path, _owner.stop = path, stop
            try:
                check_stop()
                yield
            finally:
                _owner.path, _owner.stop = None, None
    finally:
        LOCK.release()


def check_stop():
    stop = getattr(_owner, 'stop', None)
    if stop is not None and stop.is_set():
        raise KeyboardInterrupt()


def wait(seconds):
    stop = getattr(_owner, 'stop', None)
    if stop is None:
        time.sleep(seconds)
    elif stop.wait(seconds):
        raise KeyboardInterrupt()
