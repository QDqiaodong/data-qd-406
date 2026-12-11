"""Publish sealed calibration snapshots over a local Linux socket.

The broker keeps the active snapshot in memory and hands out independent
sealed read-only memfds over a ``SOCK_SEQPACKET`` Unix socket.  Each source
path is served by a dedicated worker process: the worker owns the read end
of the source (a regular file or a FIFO) and performs the blocking reads,
so an operator can replace a stalled source online with
``switch_source`` without disturbing established connections.
"""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import socketserver
import stat as stat_module
import struct
import time as _time
import zlib
from threading import Condition, Event, Lock as _Lock

LIMIT = 65536
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
WORKER_TIMEOUT = 10.0

# Every handler runs several Python threads (one per request, plus a sender
# per connection).  With glibc's defaults each thread that allocates gets a
# private malloc arena whose address-space reservation (a ~64 MiB PROT_NONE
# guard plus an 8 MiB heap) blows through the 64 MiB user-space budget long
# before real memory is touched.  Bound the process to a single arena and
# give each thread a small stack so virtual usage tracks actual RSS instead
# of per-thread reservations.  Both are best-effort: on a libc without
# ``mallopt`` or a platform that rejects the stack size the broker still
# runs, just with a larger virtual footprint.
THREAD_STACK_SIZE = 512 * 1024
_M_ARENA_MAX = -8


def _constrain_address_space():
    try:
        import ctypes

        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        libc.mallopt(_M_ARENA_MAX, 1)
    except (OSError, AttributeError):
        pass
    try:
        import threading

        threading.stack_size(THREAD_STACK_SIZE)
    except (OSError, ValueError):
        pass


_constrain_address_space()

# Bundle ("CAL1") publication limits.
BUNDLE_MAGIC = b'CAL1'
BUNDLE_HEADER_LEN = 8
MAX_DIRECTORY_LEN = 256 * 1024
MAX_BUNDLE_ENTRIES = 1024
MAX_AXIS_BYTES = 32768
MAX_FRAME_BYTES = 33024
MAX_REVISION = 65535
HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z')
# Control-channel entries are streamed in small SEQPACKET chunks so every
# message fits comfortably in a Unix socket buffer.
ENTRY_CHUNK = 32


def _close_inherited_fds(keep=()):
    # A forked child inherits the whole parent descriptor table, including
    # client connections and internal socket pairs.  Keeping those open in a
    # long-lived worker disturbs the parent's kernel socket state (lost
    # packets and spurious end-of-file).  Close every inherited descriptor
    # except the standard streams and an explicit allow-list of the child's
    # own working descriptors.
    keep = {0, 1, 2, *keep}
    try:
        inherited = [int(name) for name in os.listdir('/proc/self/fd')]
    except OSError:
        return
    for fd in inherited:
        if fd in keep:
            continue
        try:
            os.close(fd)
        except OSError:
            pass


def _is_int(value):
    return type(value) is int


class BundleError(Exception):
    """A bundle publication error carrying the protocol error code."""


def _read_exact(fd, count):
    """Read exactly ``count`` bytes from a blocking descriptor.

    A short read (the source reaches EOF before delivering all the bytes)
    is an outer boundary error.  Reads otherwise block until bytes arrive, so
    a FIFO paused before EOF simply waits.
    """
    chunks = []
    remaining = count
    while remaining:
        chunk = os.read(fd, min(remaining, 65536))
        if chunk == b'':
            raise BundleError('bad_bundle')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def _verify_frame(frame, expected_len, expected_sha):
    """Authenticate one zlib frame.

    Returns the decoded bytes when the frame is exactly one complete zlib
    stream with no trailing data, decodes to ``expected_len`` bytes and
    matches ``expected_sha``; returns ``None`` otherwise, so a single bad
    frame only disables that one frame (it does not poison the bundle).
    """
    if not (1 <= len(frame) <= MAX_FRAME_BYTES):
        return None
    decoder = zlib.decompressobj()
    try:
        decoded = decoder.decompress(frame, MAX_AXIS_BYTES + 1)
        if decoder.unconsumed_tail or decoder.unused_data:
            return None
        decoded += decoder.flush()
    except zlib.error:
        return None
    if len(decoded) != expected_len:
        return None
    if hashlib.sha256(decoded).hexdigest() != expected_sha:
        return None
    return decoded


def _xor_bytes(left, right):
    # The integer path runs in C and keeps even a 32 KiB repair well inside
    # the 64 MiB user-space budget.
    return (int.from_bytes(left, 'little')
            ^ int.from_bytes(right, 'little')).to_bytes(len(left), 'little')


def _parse_directory(raw, outer_sha):
    """Validate the JSON directory and return its ordered entries."""
    if hashlib.sha256(raw).hexdigest() != outer_sha:
        raise BundleError('bad_bundle')
    try:
        directory = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BundleError('bad_bundle')
    if not isinstance(directory, list) or not (1 <= len(directory) <= MAX_BUNDLE_ENTRIES):
        raise BundleError('bad_bundle')
    seen = set()
    normalized = []
    for item in directory:
        if (not isinstance(item, list) or len(item) != 4
                or not _is_int(item[0]) or not _is_int(item[1])
                or not isinstance(item[2], list) or len(item[2]) != 3
                or not isinstance(item[3], list) or len(item[3]) != 3):
            raise BundleError('bad_bundle')
        rev, axis_len, lengths, digests = item
        if not (1 <= rev <= MAX_REVISION) or rev in seen:
            raise BundleError('bad_bundle')
        if not (1 <= axis_len <= MAX_AXIS_BYTES):
            raise BundleError('bad_bundle')
        if not all(_is_int(value) and 1 <= value <= MAX_FRAME_BYTES
                   for value in lengths):
            raise BundleError('bad_bundle')
        if not all(isinstance(digest, str) and HEX64_RE.match(digest)
                   for digest in digests):
            raise BundleError('bad_bundle')
        seen.add(rev)
        normalized.append((rev, axis_len, tuple(lengths), tuple(digests)))
    return normalized


def _bundle_child_main(path, control_fd, outer_sha):
    """Read and authenticate one bundle in an isolated child process.

    The child never holds broker client sockets and only streams the source;
    a FIFO stalled before EOF therefore blocks this process alone.  Verified
    pair bytes are written straight into a sealed memfd (kernel memory), so
    the 1024-revision case keeps the service process's user-space footprint
    small.
    """
    control = socket.socket(fileno=control_fd)
    source = -1
    try:
        source = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        control.sendall(json.dumps({'error': 'bad_bundle'}).encode())
        control.close()
        return
    try:
        header = _read_exact(source, BUNDLE_HEADER_LEN)
        if header[:4] != BUNDLE_MAGIC:
            raise BundleError('bad_bundle')
        directory_len = struct.unpack('<I', header[4:])[0]
        if not (1 <= directory_len <= MAX_DIRECTORY_LEN):
            raise BundleError('bad_bundle')
        directory_raw = _read_exact(source, directory_len)
        entries = _parse_directory(directory_raw, outer_sha)

        store = os.memfd_create(
            'calibration-bundle', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        offset = 0
        usable = []
        all_entries = []
        try:
            for rev, axis_len, lengths, digests in entries:
                frame_l = _read_exact(source, lengths[0])
                frame_r = _read_exact(source, lengths[1])
                frame_p = _read_exact(source, lengths[2])
                left = _verify_frame(frame_l, axis_len, digests[0])
                right = _verify_frame(frame_r, axis_len, digests[1])
                parity = _verify_frame(frame_p, axis_len, digests[2])

                left_mode = 'direct' if left is not None else None
                right_mode = 'direct' if right is not None else None
                pair = None
                if left is not None and right is not None:
                    pair = (left, right)
                elif left is not None and parity is not None:
                    repaired = _xor_bytes(left, parity)
                    # The repair must reproduce the catalog digest of the
                    # missing axis before the revision may be delivered.
                    if hashlib.sha256(repaired).hexdigest() == digests[1]:
                        right = repaired
                        right_mode = 'repaired'
                        pair = (left, repaired)
                elif right is not None and parity is not None:
                    repaired = _xor_bytes(right, parity)
                    if hashlib.sha256(repaired).hexdigest() == digests[0]:
                        left = repaired
                        left_mode = 'repaired'
                        pair = (repaired, right)

                digest_pair = None
                if pair is not None:
                    hasher = hashlib.sha256()
                    for axis in pair:
                        view = memoryview(axis)
                        while view:
                            written = os.write(store, view[:65536])
                            view = view[written:]
                        hasher.update(axis)
                    digest_pair = hasher.hexdigest()
                    usable.append(rev)

                record = {
                    'rev': rev,
                    'n': axis_len,
                    'offset': offset,
                    'usable': pair is not None,
                    'sha256': digest_pair,
                    'left_mode': left_mode,
                    'right_mode': right_mode,
                }
                all_entries.append(record)
                if pair is not None:
                    offset += 2 * axis_len

            # Outer boundary: no trailing byte is tolerated.
            tail = os.read(source, 1)
            if tail:
                raise BundleError('bad_bundle')
            if not usable:
                raise BundleError('no_usable_revision')

            fcntl.fcntl(store, fcntl.F_ADD_SEALS, SEALS)
            sealed = os.open(
                f'/proc/self/fd/{store}', os.O_RDONLY | os.O_CLOEXEC
            )
            os.close(store)
            store = -1
            for start in range(0, len(all_entries), ENTRY_CHUNK):
                control.sendall(json.dumps({
                    'entries': all_entries[start:start + ENTRY_CHUNK]
                }).encode())
            socket.send_fds(
                control,
                [json.dumps({'done': True, 'size': offset,
                             'ready': len(usable)}).encode()],
                [sealed],
            )
            os.close(sealed)
        finally:
            if store >= 0:
                os.close(store)
    except BundleError as error:
        control.sendall(
            json.dumps({'error': str(error)}).encode()
        )
    except Exception:
        control.sendall(json.dumps({'error': 'bad_bundle'}).encode())
    finally:
        try:
            os.close(source)
        except OSError:
            pass
        control.close()


class Worker:
    """A child process responsible for reading one source path."""

    def __init__(self, path, epoch, pid, control, wake_write):
        self.path = Path(path)
        self.epoch = epoch
        self.pid = pid
        self._control = control
        self._wake_write = wake_write
        self._closed = False
        # Serializes control-socket exchanges so concurrent broker threads
        # never consume each other's worker replies.
        self._call_lock = _Lock()

    # -- parent side -------------------------------------------------------

    @classmethod
    def start(cls, path, epoch):
        parent_ctrl, child_ctrl = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        parent_ctrl.set_inheritable(False)
        child_ctrl.set_inheritable(False)
        wake_read, wake_write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            try:
                parent_ctrl.close()
                os.close(wake_write)
                # Drop every inherited client/internal socket; this worker
                # only needs its control socket and wake pipe.
                _close_inherited_fds(keep=(child_ctrl.fileno(), wake_read))
                cls._child_main(str(path), epoch, child_ctrl, wake_read)
            except BaseException:
                os._exit(1)
            os._exit(0)
        child_ctrl.close()
        os.close(wake_read)
        # The parent keeps no source descriptors; the child opens the path
        # lazily so the source may be created after the broker starts.
        return cls(path, epoch, pid, parent_ctrl, wake_write)

    def _call(self, message, fds=(), timeout=WORKER_TIMEOUT):
        payload = json.dumps(message).encode()
        # Serialize control-socket exchanges so concurrent broker threads
        # never consume each other's worker replies.
        with self._call_lock:
            if fds:
                socket.send_fds(self._control, [payload], list(fds))
            else:
                self._control.sendall(payload)
            if timeout is None:
                data, received, _, _ = socket.recv_fds(
                    self._control, 4096, 1
                )
            else:
                readable, _, _ = select.select(
                    [self._control], [], [], timeout
                )
                if not readable:
                    raise RuntimeError('worker unresponsive')
                data, received, _, _ = socket.recv_fds(
                    self._control, 4096, 1
                )
        for extra in received:
            os.close(extra)
        reply = json.loads(data)
        if not isinstance(reply, dict) or not reply.get('ok'):
            raise RuntimeError(reply.get('error', 'invalid worker reply'))
        return reply

    def read_into(self, memfd):
        # A source may legitimately stall for a long time before delivering
        # its bytes, so this exchange waits without a timeout.
        return self._call({'op': 'read'}, [memfd], timeout=None)

    def commit(self, memfd):
        self._call({'op': 'commit'}, [memfd])

    def retire(self):
        """Wake any blocked read, close the source and wait for the exit."""
        if self._closed:
            return
        self._wake()
        try:
            self._call({'op': 'retire'})
            self._call({'op': 'quit'})
        except (OSError, RuntimeError):
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self._reap()
        self._close_parent_fds()

    def close(self):
        if self._closed:
            return
        self._wake()
        try:
            self._call({'op': 'quit'})
        except (OSError, RuntimeError):
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self._reap()
        self._close_parent_fds()

    def _wake(self):
        try:
            os.write(self._wake_write, b'x')
        except OSError:
            pass

    def _reap(self):
        # Workers are always reaped explicitly; no global SIGCHLD handler is
        # installed so that subprocess users of the broker keep working.
        end = _time.monotonic() + 1.0
        while _time.monotonic() < end:
            try:
                done, _ = os.waitpid(self.pid, os.WNOHANG)
                if done:
                    return
            except ChildProcessError:
                return
            except InterruptedError:
                continue
            _time.sleep(0.01)
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass

    def _close_parent_fds(self):
        self._closed = True
        if self._wake_write >= 0:
            try:
                os.close(self._wake_write)
            except OSError:
                pass
        try:
            self._control.close()
        except OSError:
            pass

    # -- child side --------------------------------------------------------

    @staticmethod
    def _child_main(path, epoch, control, wake_fd):
        source_fd = -1
        poller = select.poll()
        poller.register(wake_fd, select.POLLIN)
        while True:
            data, fds, _, _ = socket.recv_fds(control, 4096, 1)
            if not data:
                return
            message = json.loads(data)
            op = message.get('op')
            try:
                if op == 'read':
                    if not fds:
                        raise RuntimeError('missing snapshot descriptor')
                    if source_fd < 0:
                        source_fd = Worker._open_source(path)
                        poller.register(source_fd, select.POLLIN)
                    info = Worker._child_read(
                        source_fd, fds[0], poller, wake_fd
                    )
                    # memfd stays open; the parent asks to seal via commit().
                    control.sendall(json.dumps(info).encode())
                elif op == 'commit':
                    if not fds:
                        raise RuntimeError('missing snapshot descriptor')
                    fcntl.fcntl(fds[0], fcntl.F_ADD_SEALS, SEALS)
                    os.close(fds[0])
                    control.sendall(b'{"ok": true}')
                elif op == 'retire':
                    Worker._child_close_source(source_fd, poller)
                    source_fd = -1
                    control.sendall(b'{"ok": true}')
                elif op == 'quit':
                    control.sendall(b'{"ok": true}')
                    return
                else:
                    raise RuntimeError('unknown worker operation')
            except Exception as error:  # child stays alive for further requests
                for fd in fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    control.sendall(json.dumps({'error': str(error)}).encode())
                except OSError:
                    return

    @staticmethod
    def _open_source(path):
        # A blocking open of a FIFO waits for a writer, so a FIFO that is not
        # fed yet cannot produce a spurious EOF.  Regular files open directly.
        return os.open(path, os.O_RDONLY | os.O_CLOEXEC)

    @staticmethod
    def _child_close_source(source_fd, poller):
        if source_fd >= 0:
            try:
                poller.unregister(source_fd)
            except OSError:
                pass
            try:
                os.close(source_fd)
            except OSError:
                pass

    @staticmethod
    def _child_read(source_fd, memfd, poller, wake_fd):
        # Regular files are re-read from the beginning on every publication.
        try:
            os.lseek(source_fd, 0, os.SEEK_SET)
        except OSError:
            pass
        chunks = []
        total = 0
        retired = False
        while total <= LIMIT:
            for fd, _event in poller.poll():
                if fd == wake_fd:
                    try:
                        os.read(wake_fd, 64)
                    except OSError:
                        pass
                    retired = True
                    break
                if fd == source_fd:
                    try:
                        chunk = os.read(source_fd, 65536)
                    except BlockingIOError:
                        continue
                    if chunk == b'':
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            else:
                continue
            break
        if retired:
            os.close(memfd)
            raise RuntimeError('source_retired')
        data = b''.join(chunks)
        if not 1 <= len(data) <= LIMIT:
            raise ValueError('candidate size or digest mismatch')
        written = 0
        while written < len(data):
            done = os.write(memfd, data[written:])
            if done <= 0:
                raise OSError('short snapshot write')
            written += done
        return {
            'ok': True,
            'len': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
        }


class Broker:
    def __init__(self, candidate):
        self.candidate = Path(candidate)
        self._cond = Condition()
        self.generation = 0
        self.active = None
        self.epoch = 1
        self._workers = {1: Worker.start(candidate, 1)}
        self._switching = False
        self._pending = {}
        self._waiters = {}
        self._watches = {}
        # Bundle ("CAL1") state, independent of the original snapshots:
        # bundle_generation is its own compare-and-set counter.
        self.bundle_generation = 0
        self.bundle = None  # (fd, size, {rev: record})
        self._bundle_busy = False
        self._bundle_pid = None

    def close(self):
        with self._cond:
            workers = list(self._workers.values())
            active = self.active
            bundle = self.bundle
            bundle_pid = self._bundle_pid
            self.active = None
            self.bundle = None
            self._workers.clear()
        for worker in workers:
            worker.close()
        if active:
            os.close(active[0])
        if bundle:
            os.close(bundle[0])
        if bundle_pid:
            try:
                os.kill(bundle_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(bundle_pid, 0)
            except ChildProcessError:
                pass

    # -- publishing --------------------------------------------------------

    def publish(self, expected, digest, connection, publish_id):
        if not _is_int(expected) or not isinstance(digest, str) or not digest:
            raise ValueError('expected generation and digest')
        key = (connection, publish_id)
        with self._cond:
            if expected != self.generation:
                raise ValueError('stale publication generation')
            worker = self._workers[self.epoch]
            entry = {'epoch': self.epoch, 'retired': False}
            self._pending[key] = entry
        try:
            memfd = os.memfd_create(
                'calibration', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            )
            try:
                try:
                    info = worker.read_into(memfd)
                except RuntimeError as exc:
                    if str(exc) == 'source_retired':
                        return {'error': 'source_retired'}
                    raise
                size = info['len']
                if not 1 <= size <= LIMIT or info['sha256'] != digest:
                    raise ValueError('candidate size or digest mismatch')
                with self._cond:
                    current = self._pending.get(key)
                    if current is None or current['retired']:
                        return {'error': 'source_retired'}
                    if expected != self.generation:
                        raise ValueError('stale publication generation')
                    worker.commit(memfd)
                    sealed = os.open(
                        f'/proc/self/fd/{memfd}', os.O_RDONLY | os.O_CLOEXEC
                    )
                    previous = self.active
                    self.active = (sealed, size, digest)
                    delivered_generation = self.generation + 1
                    self.generation = delivered_generation
                    if previous:
                        os.close(previous[0])
                    waiters = self._waiters.pop(expected, ())
                    for watch in waiters:
                        watch['generation'] = delivered_generation
                        watch['event'].set()
                    return {'generation': delivered_generation}
            finally:
                os.close(memfd)
        finally:
            with self._cond:
                self._pending.pop(key, None)

    # -- snapshots ---------------------------------------------------------

    def acquire_via(self, deliver):
        """Build the acquire response and hand it to the delivery callback."""
        with self._cond:
            if self.active is None:
                raise ValueError('no snapshot published')
            fd, size, digest = self.active
            generation = self.generation
            independent = os.open(
                f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC
            )
        raw = json.dumps(
            {'generation': generation, 'size': size, 'sha256': digest}
        ).encode()
        try:
            deliver(raw, [independent])
        finally:
            os.close(independent)

    def source_status(self):
        with self._cond:
            return {'epoch': self.epoch, 'worker_pid': self._workers[self.epoch].pid}

    # -- calibration bundles ----------------------------------------------

    def publish_bundle(self, path, expected, outer_sha):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise BundleError('bad_request')
        try:
            mode = os.stat(path).st_mode
        except OSError:
            raise BundleError('bad_request')
        if not (stat_module.S_ISREG(mode) or stat_module.S_ISFIFO(mode)):
            raise BundleError('bad_request')
        if not _is_int(expected) or not isinstance(outer_sha, str) \
                or not HEX64_RE.match(outer_sha):
            raise BundleError('bad_request')

        with self._cond:
            # Compare-and-set is evaluated before the one-reader gate, so a
            # wrong generation always reports stale_bundle.
            if expected != self.bundle_generation:
                return {'error': 'stale_bundle'}
            if self._bundle_busy:
                return {'error': 'bundle_busy'}
            self._bundle_busy = True

        parent_ctrl, child_ctrl = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        parent_ctrl.set_inheritable(False)
        child_ctrl.set_inheritable(False)
        try:
            pid = os.fork()
        except BaseException:
            with self._cond:
                self._bundle_busy = False
            parent_ctrl.close()
            child_ctrl.close()
            raise
        if pid == 0:
            try:
                parent_ctrl.close()
                # Drop every broker socket; the child only needs its control
                # channel and the source it opens itself.
                _close_inherited_fds(keep=(child_ctrl.fileno(),))
                _bundle_child_main(path, child_ctrl.fileno(), outer_sha)
            except BaseException:
                os._exit(1)
            os._exit(0)
        child_ctrl.close()
        entries = []
        sealed_fd = None
        done = None
        error = None
        try:
            with self._cond:
                self._bundle_pid = pid
            while error is None:
                try:
                    data, received, _, _ = socket.recv_fds(
                        parent_ctrl, 65536, 1
                    )
                except OSError:
                    error = 'bad_bundle'
                    break
                if not data:
                    error = 'bad_bundle'
                    break
                for extra in received[1:]:
                    os.close(extra)
                try:
                    message = json.loads(data)
                    if not isinstance(message, dict):
                        raise ValueError
                except (ValueError, json.JSONDecodeError):
                    if received:
                        os.close(received[0])
                    error = 'bad_bundle'
                    break
                if 'error' in message:
                    error = message['error'] if isinstance(
                        message['error'], str) else 'bad_bundle'
                    if received:
                        os.close(received[0])
                    break
                if 'entries' in message:
                    if not isinstance(message['entries'], list) or received:
                        error = 'bad_bundle'
                        break
                    entries.extend(message['entries'])
                    continue
                if message.get('done'):
                    done = message
                    if len(received) != 1:
                        error = 'bad_bundle'
                        break
                    sealed_fd = received[0]
                    break
                error = 'bad_bundle'
                break
        finally:
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
            with self._cond:
                self._bundle_pid = None

        try:
            if error is not None:
                # Any failure leaves the existing bundle untouched; the
                # finally block releases any descriptor the child sent.
                return {'error': error}

            by_rev = {}
            ready = 0
            for record in entries:
                if record['usable']:
                    by_rev[record['rev']] = record
                    ready += 1
            if ready != done['ready'] or not ready:
                return {'error': 'bad_bundle'}

            with self._cond:
                # Re-check the generation under the lock: another publication
                # cannot run while busy, but keep the gate semantics explicit.
                if expected != self.bundle_generation:
                    return {'error': 'stale_bundle'}
                previous = self.bundle
                new_generation = self.bundle_generation + 1
                self.bundle = (sealed_fd, done['size'], by_rev)
                self.bundle_generation = new_generation
                sealed_fd = None
            if previous:
                os.close(previous[0])
            return {'generation': new_generation, 'ready': ready}
        finally:
            with self._cond:
                self._bundle_busy = False
            if sealed_fd is not None:
                os.close(sealed_fd)
            try:
                parent_ctrl.close()
            except OSError:
                pass

    def acquire_pair_via(self, left_window, right_window, deliver):
        left = _validate_window(left_window)
        right = _validate_window(right_window)
        with self._cond:
            if self.bundle is None:
                raise BundleError('pair_unavailable')
            fd, _size, records = self.bundle
            # A revision qualifies only when it lies inside both closed windows
            # and each side's verification mode is permitted: a direct axis
            # satisfies every device, while a repaired axis needs that side's
            # explicit allow_repair.  The greatest qualifying revision wins.
            candidates = []
            for rev, record in records.items():
                if not (_window_contains(left, rev)
                        and _window_contains(right, rev)):
                    continue
                if record['left_mode'] == 'repaired' and not left[2]:
                    continue
                if record['right_mode'] == 'repaired' and not right[2]:
                    continue
                candidates.append(rev)
            if not candidates:
                raise BundleError('pair_unavailable')
            rev = max(candidates)
            record = records[rev]
            pair_fd = os.open(
                f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC
            )
            generation = self.bundle_generation
            offset = record['offset']
            pair_size = 2 * record['n']
            metadata = {
                'generation': generation,
                'revision': rev,
                'left_size': record['n'],
                'size': pair_size,
                'sha256': record['sha256'],
                'left_mode': record['left_mode'],
                'right_mode': record['right_mode'],
            }
        # Extract just this revision's pair into its own sealed descriptor.
        # The copy runs entirely in the kernel, so the pair bytes never enter
        # the broker's address space and later bundle commits cannot affect
        # the descriptor already handed to this client.
        independent = os.memfd_create(
            'calibration-pair', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        try:
            # Copy with explicit, independently-advanced offsets so a transfer
            # that needs more than one kernel call appends instead of
            # re-anchoring the destination at zero.
            remaining = pair_size
            src_off = offset
            dst_off = 0
            while remaining:
                try:
                    moved = os.copy_file_range(
                        pair_fd, independent, remaining, src_off, dst_off
                    )
                except OSError:
                    # Some filesystems reject copy_file_range; sendfile works
                    # between these file-backed descriptors as a fallback.
                    before = os.lseek(independent, 0, os.SEEK_CUR)
                    moved = os.sendfile(
                        independent, pair_fd, src_off, remaining
                    )
                    # sendfile has no explicit destination offset; it uses the
                    # descriptor's current position, which must stay in step.
                    if os.lseek(independent, 0, os.SEEK_CUR) != before + moved:
                        raise OSError('sendfile destination offset drift')
                if moved <= 0:
                    raise OSError('short pair copy')
                remaining -= moved
                src_off += moved
                dst_off += moved
            fcntl.fcntl(independent, fcntl.F_ADD_SEALS, SEALS)
            sealed = os.dup(independent)
        finally:
            os.close(pair_fd)
            os.close(independent)
        raw = json.dumps(metadata).encode()
        try:
            deliver(raw, [sealed])
        finally:
            os.close(sealed)

    # -- online source switching -------------------------------------------

    def switch_source(self, candidate, digest):
        with self._cond:
            if self._switching:
                return {'error': 'switch_busy'}
            self._switching = True
        try:
            data, error = trial_read(candidate, digest)
            if error is not None:
                return {'error': error}
            with self._cond:
                old_epoch = self.epoch
                old_worker = self._workers[old_epoch]
                new_epoch = old_epoch + 1
                try:
                    new_worker = Worker.start(candidate, new_epoch)
                except OSError as exc:
                    return {'error': str(exc)}
                for entry in self._pending.values():
                    if entry['epoch'] == old_epoch:
                        entry['retired'] = True
                self._workers[new_epoch] = new_worker
                self._workers.pop(old_epoch, None)
                self.epoch = new_epoch
                self._cond.notify_all()
            old_worker.retire()
            return {'epoch': new_epoch, 'worker_pid': new_worker.pid}
        finally:
            with self._cond:
                self._switching = False
                self._cond.notify_all()

    # -- watch -------------------------------------------------------------

    def watch_via(self, after, deliver, connection):
        if not _is_int(after):
            raise ValueError('invalid after generation')
        with self._cond:
            if self.active is None:
                raise ValueError('no snapshot published')
            if after != self.generation:
                raise ValueError('after must equal current generation')
            event = Event()
            entry = {'event': event, 'generation': None, 'connection': connection}
            self._waiters.setdefault(after, []).append(entry)
            self._watches.setdefault(connection, []).append(entry)
        try:
            deliver(json.dumps({'watching': True}).encode())
            while not event.wait(0.2):
                # The I/O thread drops this connection's watches on close; once
                # the entry disappears, the peer has disconnected.
                still_registered = False
                with self._cond:
                    for waiters in self._waiters.values():
                        if entry in waiters:
                            still_registered = True
                            break
                if not still_registered:
                    return
            generation = entry['generation']
            with self._cond:
                fd, size, digest = self.active
                independent = os.open(
                    f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC
                )
                metadata = json.dumps(
                    {
                        'generation': generation,
                        'size': size,
                        'sha256': digest,
                    }
                ).encode()
            try:
                deliver(metadata, [independent])
            finally:
                os.close(independent)
        finally:
            self._forget_watch(connection, entry)

    def _forget_watch(self, connection, entry):
        with self._cond:
            for waiters in self._waiters.values():
                try:
                    waiters.remove(entry)
                except ValueError:
                    pass
            watches = self._watches.get(connection)
            if watches:
                try:
                    watches.remove(entry)
                except ValueError:
                    pass
                if not watches:
                    self._watches.pop(connection, None)

    def connection_closed(self, connection):
        with self._cond:
            for entry in self._watches.pop(connection, ()):
                for waiters in self._waiters.values():
                    try:
                        waiters.remove(entry)
                    except ValueError:
                        pass


def trial_read(candidate, digest):
    """Read and validate a candidate without touching the serving source.

    The read runs in a short-lived child process: FIFO blocking semantics and
    the associated open/poll interactions then never disturb the broker's own
    threads or file table.  Bytes are streamed back through a pipe.
    """
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            # Drop inherited client/internal sockets; keep only the pipe back
            # to the parent and the source descriptor opened below.
            _close_inherited_fds(keep=(write_fd,))
            _trial_child(candidate, write_fd)
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(write_fd)
    chunks = []
    total = 0
    error = None
    try:
        while total <= LIMIT:
            try:
                chunk = os.read(read_fd, 65536)
            except OSError as exc:
                error = str(exc)
                break
            if chunk == b'':
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(read_fd)
    # Reap the trial child promptly.
    try:
        done, status = os.waitpid(pid, 0)
    except ChildProcessError:
        status = 0
    if error is not None:
        return None, error
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        return None, 'candidate size or digest mismatch'
    data = b''.join(chunks)
    if not 1 <= len(data) <= LIMIT or hashlib.sha256(data).hexdigest() != digest:
        return None, 'candidate size or digest mismatch'
    return data, None


def _trial_child(candidate, write_fd):
    # A blocking FIFO open waits for a writer, so an unfed FIFO cannot yield a
    # spurious EOF; regular files open immediately.
    source = os.open(str(candidate), os.O_RDONLY | os.O_CLOEXEC)
    try:
        while True:
            chunk = os.read(source, 65536)
            if chunk == b'':
                break
            view = memoryview(chunk)
            while view:
                written = os.write(write_fd, view)
                view = view[written:]
    finally:
        os.close(source)
        os.close(write_fd)


def validate_switch_request(candidate, digest):
    if not isinstance(candidate, str) or not os.path.isabs(candidate):
        raise ValueError('candidate must be a local absolute path')
    if not isinstance(digest, str) or not digest:
        raise ValueError('expected digest')
    try:
        mode = os.stat(candidate).st_mode
    except OSError as exc:
        raise ValueError(str(exc))
    if not (stat_module.S_ISREG(mode) or stat_module.S_ISFIFO(mode)):
        raise ValueError('candidate must be a regular file or FIFO')


def _validate_window(window):
    """Validate one [min_rev, max_rev, allow_repair] request window."""
    if not isinstance(window, (list, tuple)) or len(window) != 3:
        raise BundleError('bad_request')
    low, high, allow_repair = window
    # bool is an int subclass; the protocol's last element must be a real
    # boolean and the bounds real integers.
    if not _is_int(low) or not _is_int(high) or not isinstance(allow_repair, bool):
        raise BundleError('bad_request')
    if not (1 <= low <= MAX_REVISION and 1 <= high <= MAX_REVISION) or low > high:
        raise BundleError('bad_request')
    return low, high, allow_repair


def _window_contains(window, rev):
    return window[0] <= rev <= window[1]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        connection = self.request
        # Concurrency model for one SOCK_SEQPACKET connection.
        #
        # Two fixed threads touch two different sockets:
        #   * the handler thread only blocks reading requests from the client
        #     connection and dispatches each request to a worker thread;
        #   * the sender thread blocks reading worker results from an internal
        #     socket pair and writes them to the client connection.
        # Worker threads never touch the client socket.  Every socket is thus
        # driven by exactly one thread in one direction, which matches the
        # arrangement that is reliable under concurrent SOCK_SEQPACKET traffic.
        from threading import Lock as _Lock, Thread as _Thread

        reply_read, reply_write = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        reply_read.set_inheritable(False)
        reply_write.set_inheritable(False)
        reply_lock = _Lock()
        next_publish = 0
        stop = False

        def send_reply(payload, fds=()):
            # Runs on worker threads; the internal pair is the only socket
            # they write to, and the lock serializes those writes.
            try:
                with reply_lock:
                    if fds:
                        socket.send_fds(reply_write, [payload], list(fds))
                    else:
                        reply_write.sendall(payload)
            except OSError:
                for extra in fds:
                    try:
                        os.close(extra)
                    except OSError:
                        pass

        def run_request(message, publish_id, trunc):
            def finish(obj, fds=()):
                payload = (
                    obj if isinstance(obj, (bytes, bytearray))
                    else json.dumps(obj).encode()
                )
                send_reply(payload, fds)

            try:
                if trunc:
                    raise ValueError('request exceeds size limit')
                obj = json.loads(message)
                if not isinstance(obj, dict):
                    raise ValueError('expected request object')
                op = obj.get('op')
                if op == 'acquire':
                    try:
                        self.server.broker.acquire_via(
                            lambda payload, fds: finish(payload, fds)
                        )
                    except (ValueError, OSError, RuntimeError) as error:
                        finish({'error': str(error)})
                    return
                if op == 'watch':
                    try:
                        self.server.broker.watch_via(
                            obj.get('after'),
                            lambda payload, fds=(): send_reply(payload, fds),
                            connection,
                        )
                    except (ValueError, OSError, RuntimeError) as error:
                        finish({'error': str(error)})
                    return
                if op == 'publish':
                    result = self.server.broker.publish(
                        obj.get('expected'),
                        obj.get('sha256'),
                        connection,
                        publish_id,
                    )
                elif op == 'publish_bundle':
                    result = self.server.broker.publish_bundle(
                        obj.get('path'),
                        obj.get('expected'),
                        obj.get('sha256'),
                    )
                elif op == 'acquire_pair':
                    try:
                        self.server.broker.acquire_pair_via(
                            obj.get('left'),
                            obj.get('right'),
                            lambda payload, fds: finish(payload, fds),
                        )
                    except (BundleError, ValueError, OSError, RuntimeError) as error:
                        finish({'error': str(error)})
                    return
                elif op == 'source_status':
                    result = self.server.broker.source_status()
                elif op == 'switch_source':
                    candidate = obj.get('candidate')
                    digest_value = obj.get('sha256')
                    validate_switch_request(candidate, digest_value)
                    result = self.server.broker.switch_source(
                        candidate, digest_value
                    )
                else:
                    raise ValueError('unknown operation')
            except (BundleError, ValueError, OSError, RecursionError, RuntimeError) as error:
                result = {'error': str(error)}
            finish(result)

        def sender_loop():
            # Sole writer of the client connection; sole reader of the
            # internal reply channel.  Both are blocking sockets.
            while not stop:
                try:
                    data, fds, _, _ = socket.recv_fds(reply_read, 4096, 1)
                except OSError:
                    return
                if not data:
                    return
                try:
                    if fds:
                        socket.send_fds(connection, [data], fds)
                    else:
                        connection.sendall(data)
                except OSError:
                    for extra in fds:
                        try:
                            os.close(extra)
                        except OSError:
                            pass
                    return
                for extra in fds:
                    try:
                        os.close(extra)
                    except OSError:
                        pass

        sender = _Thread(target=sender_loop, daemon=True)
        sender.start()
        try:
            while True:
                raw, _, flags, _ = connection.recvmsg(1024)
                if not raw:
                    break
                trunc = bool(flags & socket.MSG_TRUNC)
                publish_id = next_publish
                next_publish += 1
                _Thread(
                    target=run_request,
                    args=(raw, publish_id, trunc),
                    daemon=True,
                ).start()
        finally:
            stop = True
            for sock in (reply_write, reply_read):
                try:
                    sock.close()
                except OSError:
                    pass
            self.server.broker.connection_closed(connection)


class Server(socketserver.ThreadingUnixStreamServer):
    socket_type = socket.SOCK_SEQPACKET
    daemon_threads = True

    def __init__(self, address, broker):
        self.broker = broker
        super().__init__(str(address), Handler)


def exchange(connection, op, **fields):
    connection.sendall(json.dumps({'op': op, **fields}).encode())
    data, fds, flags, _ = socket.recv_fds(connection, 1024, 1)
    try:
        result = json.loads(data)
        wanted = int(op in ('acquire', 'acquire_pair') and 'error' not in result)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(fds) != wanted:
            raise ValueError('invalid snapshot reply')
        if fds:
            os.set_inheritable(fds[0], False)
        return result, fds[0] if fds else None
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def recv_delivery(connection):
    """Receive a server-pushed watch delivery (acquire-shaped packet + FD)."""
    data, fds, flags, _ = socket.recv_fds(connection, 1024, 1)
    try:
        result = json.loads(data)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(fds) != 1:
            raise ValueError('invalid watch delivery')
        os.set_inheritable(fds[0], False)
        return result, fds[0]
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('socket')
    parser.add_argument('candidate')
    args = parser.parse_args()
    broker = Broker(args.candidate)

    def shutdown(signum, frame):
        # Stop serving and fall through to broker.close() so every worker
        # child is reaped before the process exits.
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        with Server(args.socket, broker) as server:
            try:
                server.serve_forever()
            finally:
                server.shutdown()
                Path(args.socket).unlink(missing_ok=True)
    finally:
        broker.close()


if __name__ == '__main__':
    main()
