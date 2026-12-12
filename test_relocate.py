"""Acceptance tests for the relocatable ``--bundle-work`` volume.

With ``--bundle-relocatable`` the broker additionally serves
``move_bundle_work``: an operator can move the whole calibration working
volume to a *different* local filesystem while the production line is paused,
keep the established connections (and the broker PID) alive, and only then
retire the old volume.  The staged prefix of an accepted-but-unfinished
candidate survives the move, so the one-shot FIFO producer never resends a
byte and still receives exactly one final result.

The tests run the real broker process (the flag is a startup argument), with
two real filesystems: the temporary directory under ``/tmp`` and a directory
under ``/dev/shm``.  Capacity is pinned through ``statvfs`` overrides only
where a small real volume cannot be mounted, exactly like ``test_work``.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

SNAPSHOT = str(Path(__file__).resolve().parent / 'snapshot.py')
SHM = '/dev/shm'


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def frame_for(axis_bytes):
    return zlib.compress(axis_bytes)


def build_bundle(specs, seed=0):
    """Build a CAL1 bundle; ``specs`` is (rev, n) or (rev, n, modes)."""
    directory = []
    blob = bytearray()
    truth = {}
    for spec in specs:
        rev, n = spec[0], spec[1]
        modes = spec[2] if len(spec) > 2 else (None, None)
        left = bytes(((rev * 7 + i + seed) & 0xFF) for i in range(n))
        right = bytes(((rev * 13 + i * 3 + seed) & 0xFF) for i in range(n))
        parity = bytes(a ^ b for a, b in zip(left, right))
        truth[rev] = (left, right)
        frame_l = frame_for(left)
        frame_r = frame_for(right)
        if modes[0] == 'bad':
            frame_l = frame_l[:-1] + bytes([frame_l[-1] ^ 0xFF])
        if modes[1] == 'bad':
            frame_r = frame_r[:-1] + bytes([frame_r[-1] ^ 0xFF])
        frame_p = frame_for(parity)
        directory.append([
            rev, n,
            [len(frame_l), len(frame_r), len(frame_p)],
            [sha256_hex(left), sha256_hex(right), sha256_hex(parity)],
        ])
        blob += frame_l + frame_r + frame_p
    catalog = json.dumps(directory, separators=(',', ':')).encode('utf-8')
    header = b'CAL1' + struct.pack('<I', len(catalog))
    return header + catalog + bytes(blob), catalog, truth


def exchange(connection, op, **fields):
    connection.sendall(json.dumps({'op': op, **fields}).encode())
    data, fds, flags, _ = socket.recv_fds(connection, 1024, 1)
    try:
        result = json.loads(data)
        wanted = int(op in ('acquire', 'acquire_pair') and 'error' not in result
                     and 'pending' not in fields and not result.get('waiting'))
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(fds) != wanted:
            raise ValueError('invalid reply')
        if fds:
            os.set_inheritable(fds[0], False)
        return result, fds[0] if fds else None
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def read_all(fd):
    handle = os.fdopen(os.dup(fd), 'rb')
    try:
        return handle.read()
    finally:
        handle.close()


def pair_request(conn, rev):
    return exchange(conn, 'acquire_pair',
                    left=[rev, rev, True], right=[rev, rev, True])


def _other_roots():
    """Candidate local directories that may live on another filesystem."""
    return [SHM, '/workspace', '/run', '/var/tmp', '/mnt']


def target_dir(min_free=0):
    """Create an empty directory on a filesystem other than /tmp's.

    The broker requires the target to be on a different filesystem from the
    source volume.  ``/workspace`` usually has ample free bytes; the 64 MiB
    tmpfs at ``/dev/shm`` is the fallback for small cases.  Returns ``None``
    when no suitable filesystem is available, so a test can skip instead of
    failing for an environment limitation.
    """
    source_dev = os.stat(tempfile.gettempdir()).st_dev
    best = None
    for root in _other_roots():
        try:
            if os.stat(root).st_dev == source_dev:
                continue
            stats = os.statvfs(root)
            free = stats.f_bavail * stats.f_frsize
            if free < min_free:
                continue
            if best is None or free > best[1]:
                best = (root, free)
        except OSError:
            continue
    if best is None:
        return None
    return tempfile.mkdtemp(prefix='reloc-', dir=best[0])


def shm_dir():
    return target_dir()


class RelocatableHarness:
    """Run snapshot.py as a real process with ``--bundle-relocatable``.

    ``capacity`` pins the accounting budget of each filesystem (by ``st_dev``)
    after the broker starts, so tests can simulate a small volume without
    mounting one.  ``start=False`` allows checking the startup rejection.
    """

    def __init__(self, capacity=None, start=True):
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.base = base
        self.address = str(base / 'broker.sock')
        self.source = str(base / 'source.fifo')
        os.mkfifo(self.source)
        self.work = str(base / 'work')
        self.target = target_dir()
        if self.target is None:
            self.directory.cleanup()
            raise unittest.SkipTest('no second local filesystem available')
        self.capacity = capacity
        self.proc = None
        if start:
            self.start()

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, '-B', SNAPSHOT, self.address, self.source,
             '--bundle-work', self.work, '--bundle-relocatable'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 10
        while not Path(self.address).exists():
            if self.proc.poll() is not None:
                raise RuntimeError(self.proc.stderr.read().decode())
            if time.monotonic() > deadline:
                raise RuntimeError('broker did not start')
            time.sleep(0.02)

    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        conn.settimeout(15)
        conn.connect(self.address)
        return conn

    def path(self, name):
        return str(self.base / name)

    def publish_file(self, conn, bundle, catalog, expected, name='b.bin'):
        path = self.path(name)
        Path(path).write_bytes(bundle)
        return exchange(conn, 'publish_bundle', path=path, expected=expected,
                        sha256=sha256_hex(catalog))

    def close(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            if self.proc.stderr is not None:
                self.proc.stderr.close()
        shutil.rmtree(self.target, ignore_errors=True)
        self.directory.cleanup()


class RelocatableInProcess(unittest.TestCase):
    """In-process broker used where a small capacity must be simulated.

    A real process cannot have its capacity map changed without a control
    protocol; running the broker in the test process (as ``test_work`` does)
    lets the test set ``_capacity_overrides`` per filesystem before starting.
    """

    def setUp(self):
        from snapshot import Broker, Server

        self.n = 32768
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.base = base
        self.address = str(base / 'broker.sock')
        self.source = str(base / 'source.fifo')
        os.mkfifo(self.source)
        self.work = str(base / 'work')
        self.target = target_dir()
        if self.target is None:
            self.directory.cleanup()
            raise unittest.SkipTest('no second local filesystem available')
        self.broker = Broker(self.source, bundle_work=self.work,
                             relocatable=True)
        self.server = Server(self.address, self.broker)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={'poll_interval': .02}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.broker.close()
        shutil.rmtree(self.target, ignore_errors=True)
        self.directory.cleanup()

    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        conn.settimeout(15)
        conn.connect(self.address)
        return conn

    def path(self, name):
        return str(self.base / name)

    def publish_file(self, conn, bundle, catalog, expected, name='b.bin'):
        path = self.path(name)
        Path(path).write_bytes(bundle)
        return exchange(conn, 'publish_bundle', path=path, expected=expected,
                        sha256=sha256_hex(catalog))

    def test_storage_full_leaves_old_volume_serving_then_retry_succeeds(self):
        h = self
        conn = h.connect()
        old, old_cat, truth = build_bundle([(r, 64) for r in range(1, 6)])
        result, _ = h.publish_file(conn, old, old_cat, 0)
        self.assertEqual(result, {'generation': 1, 'ready': 5})

        # Pin the target filesystem to a budget that cannot hold even one
        # pair; the source volume keeps its real capacity.
        target_dev = os.stat(h.target).st_dev
        h.broker._capacity_overrides[target_dev] = 10
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'error': 'storage_full'})
        # No partial copy is left on the target and the old volume still
        # serves; the target is still usable for a retry.
        self.assertEqual(os.listdir(h.target), [])
        self.assertTrue(os.listdir(h.work))
        info, fd = pair_request(conn, 5)
        self.assertEqual(info['generation'], 1)
        self.assertEqual(info['revision'], 5)
        os.close(fd)

        h.broker._capacity_overrides[target_dev] = 256 * 1024 * 1024
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        self.assertEqual(os.listdir(h.work), [])
        info, fd = pair_request(conn, 5)
        self.assertEqual(info['generation'], 1)
        os.close(fd)

    def test_capacity_check_counts_candidate_upper_bound(self):
        h = self
        conn = h.connect()
        old, old_cat, _ = build_bundle([(r, 128) for r in range(1, 6)])
        result, _ = h.publish_file(conn, old, old_cat, 0)
        self.assertEqual(result['generation'], 1)

        # 64 revisions at the maximum axis size need 4 MiB of pair storage;
        # the committed generation plus that candidate must both fit on the
        # target.  The catalogue is incompressible random-ish data, so the
        # bundle is small enough to keep the test quick.
        big, big_cat, _ = build_bundle(
            [(r, 32768) for r in range(1, 65)], seed=7)
        big_path = h.path('big.bin')
        Path(big_path).write_bytes(big)
        target_dev = os.stat(h.target).st_dev
        # 60 MiB is ample for the 4 MiB candidate and the tiny old bundle.
        h.broker._capacity_overrides[target_dev] = 60 * 1024 * 1024
        pub = h.connect()

        def publish():
            h.big_result = exchange(pub, 'publish_bundle', path=big_path,
                                    expected=1, sha256=sha256_hex(big_cat))
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            candidate = h.broker._active_candidate
            if candidate is not None and candidate['upper'] > 0:
                break
            time.sleep(0.005)
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(h.big_result[0].get('generation'), 2)
        info, fd = pair_request(conn, 64)
        self.assertEqual(info['revision'], 64)
        self.assertEqual(info['generation'], 2)
        os.close(fd)
        pub.close()

    def test_full_acceptance_paused_input_retry_and_selection(self):
        # The acceptance flow: an installed and trimmed old package with a
        # device-held descriptor, a candidate FIFO paused mid-frame, a target
        # too small at first, a successful retry on the same paused input, the
        # old volume made inaccessible, and the final selection/trim rules.
        h = self
        n = 128
        conn = h.connect()
        old, old_cat, old_truth = build_bundle(
            [(r, n) for r in range(5, 8)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0)[0],
                         {'generation': 1, 'ready': 3})
        info, held_fd = pair_request(conn, 6)
        self.assertEqual(info['revision'], 6)
        held_bytes = old_truth[6][0] + old_truth[6][1]
        result, _ = exchange(conn, 'trim_bundle', expected=1,
                             min_rev=6, max_rev=6)
        self.assertEqual(result, {'generation': 1, 'removed': 1})

        # Candidate: rev 20 direct, rev 30 repaired from parity.
        new, new_cat, new_truth = build_bundle(
            [(20, n), (30, n, (None, 'bad'))], seed=21)
        fifo = h.path('paused.fifo')
        os.mkfifo(fifo)
        pub = h.connect()
        box = {}

        def publish():
            box['result'] = exchange(pub, 'publish_bundle', path=fifo,
                                     expected=1,
                                     sha256=sha256_hex(new_cat))
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        write_fd = _open_writer(fifo)
        os.write(write_fd, new[:-2])          # stop inside the last frame
        self.assertTrue(thread.is_alive())

        target_dev = os.stat(h.target).st_dev
        h.broker._capacity_overrides[target_dev] = 10   # fits nothing
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'error': 'storage_full'})
        # The failed attempt left the target empty and returned its space;
        # the old package still serves and the candidate is still waiting.
        self.assertEqual(os.listdir(h.target), [])
        self.assertTrue(thread.is_alive())
        info, fd = pair_request(conn, 7)
        self.assertEqual((info['generation'], info['revision']), (1, 7))
        os.close(fd)

        # Free the target and retry on the very same paused input.
        h.broker._capacity_overrides[target_dev] = 256 * 1024 * 1024
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        # The old volume is empty; make it inaccessible as an operator would
        # before retiring the CAL1 roll.
        self.assertEqual(os.listdir(h.work), [])
        retired = h.work + '.retired'
        os.rename(h.work, retired)

        # With the old directory gone, acquisition still serves gen 1 and the
        # candidate is still waiting (its write end is open, no real EOF).
        info, fd = pair_request(conn, 7)
        self.assertEqual((info['generation'], info['revision']), (1, 7))
        os.close(fd)

        # Complete the candidate but keep the write end open: no commit yet.
        os.write(write_fd, new[-2:])
        time.sleep(0.2)
        self.assertTrue(thread.is_alive())
        info, fd = pair_request(conn, 7)
        self.assertEqual(info['generation'], 1)
        os.close(fd)

        # Closing the original write end produces a real EOF and commits.
        os.close(write_fd)
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box['result'][0], {'generation': 2, 'ready': 2})

        # A repair-permitting device selects the greatest revision (30),
        # produced from parity.
        info, fd = exchange(conn, 'acquire_pair',
                            left=[1, 65535, True], right=[1, 65535, True])
        self.assertEqual((info['generation'], info['revision']), (2, 30))
        self.assertEqual(info['right_mode'], 'repaired')
        self.assertEqual(read_all(fd), new_truth[30][0] + new_truth[30][1])
        os.close(fd)
        # A device forbidding repair selects the direct revision instead.
        info, fd = exchange(conn, 'acquire_pair',
                            left=[1, 65535, False], right=[1, 65535, False])
        self.assertEqual((info['generation'], info['revision']), (2, 20))
        self.assertEqual((info['left_mode'], info['right_mode']),
                         ('direct', 'direct'))
        self.assertEqual(read_all(fd), new_truth[20][0] + new_truth[20][1])
        os.close(fd)
        # Trimming the repaired revision keeps the direct revision available
        # to the wide window.
        result, _ = exchange(conn, 'trim_bundle', expected=2,
                             min_rev=30, max_rev=30)
        self.assertEqual(result, {'generation': 2, 'removed': 1})
        info, fd = exchange(conn, 'acquire_pair',
                            left=[1, 65535, True], right=[1, 65535, True])
        self.assertEqual((info['generation'], info['revision']), (2, 20))
        os.close(fd)
        # The earliest descriptor still returns the old revision's bytes.
        self.assertEqual(read_all(held_fd), held_bytes)
        os.close(held_fd)
        pub.close()
        os.rename(retired, h.work)

    def test_regular_file_candidate_resumes_after_move(self):
        # The resumable child also handles a regular-file source: a move
        # during verification restarts it from the staged prefix and the
        # publication still commits exactly once.
        h = self
        conn = h.connect()
        old, old_cat, _ = build_bundle([(r, 64) for r in range(1, 3)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0)[0],
                         {'generation': 1, 'ready': 2})
        new, new_cat, new_truth = build_bundle(
            [(r, 32768) for r in range(1, 65)], seed=13)
        path = h.path('candidate.bin')
        Path(path).write_bytes(new)
        pub = h.connect()
        box = {}

        def publish():
            box['result'] = exchange(pub, 'publish_bundle', path=path,
                                     expected=1,
                                     sha256=sha256_hex(new_cat))
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and h.broker._bundle_busy is False:
            time.sleep(0.005)
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box['result'][0], {'generation': 2, 'ready': 64})
        info, fd = pair_request(conn, 64)
        self.assertEqual((info['generation'], info['revision']), (2, 64))
        self.assertEqual(read_all(fd), new_truth[64][0] + new_truth[64][1])
        os.close(fd)
        pub.close()

    def test_overlapping_move_is_work_busy(self):
        # A second move while one owns the volume answers work_busy; so do a
        # publish and a trim during it.  The broker state stays consistent.
        h = self
        conn = h.connect()
        old, old_cat, _ = build_bundle([(r, 64) for r in range(1, 4)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0)[0],
                         {'generation': 1, 'ready': 3})
        h.broker._moving = True
        try:
            result, _ = exchange(conn, 'move_bundle_work', target=h.target)
            self.assertEqual(result, {'error': 'work_busy'})
            new, new_cat, _ = build_bundle([(r, 64) for r in range(4, 6)])
            path = h.path('n.bin')
            Path(path).write_bytes(new)
            result, _ = exchange(conn, 'publish_bundle', path=path,
                                 expected=1, sha256=sha256_hex(new_cat))
            self.assertEqual(result, {'error': 'work_busy'})
            result, _ = exchange(conn, 'trim_bundle', expected=1,
                                 min_rev=1, max_rev=1)
            self.assertEqual(result, {'error': 'work_busy'})
        finally:
            h.broker._moving = False
        # Once the move is gone the same operations run normally.
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})

    def test_candidate_too_large_for_target_is_storage_full(self):
        # A candidate at the CAL1 maximum (127.75 MiB) does not fit a target
        # that is otherwise large enough for the committed generation: the
        # move must answer storage_full, leave the old volume serving and
        # leave the target empty for a retry.
        h = self
        conn = h.connect()
        old, old_cat, _ = build_bundle([(r, 64) for r in range(1, 3)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0)[0],
                         {'generation': 1, 'ready': 2})
        big, big_cat, _ = build_bundle(
            [(r, 32768) for r in range(1, 1025)], seed=3)
        big_path = h.path('big.bin')
        Path(big_path).write_bytes(big)
        target_dev = os.stat(h.target).st_dev
        h.broker._capacity_overrides[target_dev] = 64 * 1024 * 1024
        pub = h.connect()
        result_holder = {}

        def publish():
            result_holder['r'] = exchange(
                pub, 'publish_bundle', path=big_path, expected=1,
                sha256=sha256_hex(big_cat))
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and h.broker._bundle_busy is False:
            time.sleep(0.01)
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'error': 'storage_full'})
        self.assertEqual(os.listdir(h.target), [])
        thread.join(60)
        # The move's refusal does not disturb the accepted publication: it
        # finishes on the old volume, which still has room for it.
        self.assertEqual(result_holder['r'][0]['generation'], 2)
        # The failed move left the target empty for a retry and the old
        # volume serving the new generation.
        self.assertEqual(os.listdir(h.target), [])
        info, fd = pair_request(conn, 2)
        self.assertEqual((info['generation'], info['revision']), (2, 2))
        os.close(fd)
        pub.close()

    def test_completed_move_then_publish_and_trim(self):
        # After a successful move the new volume owns all future accounting:
        # a new publication, a trim and another move back all work.
        h = self
        conn = h.connect()
        old, old_cat, truth = build_bundle([(r, 64) for r in range(1, 4)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0)[0],
                         {'generation': 1, 'ready': 3})
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        result, _ = exchange(conn, 'trim_bundle', expected=1,
                             min_rev=1, max_rev=1)
        self.assertEqual(result, {'generation': 1, 'removed': 1})
        new, new_cat, new_truth = build_bundle(
            [(r, 64) for r in range(5, 9)], seed=11)
        result, _ = h.publish_file(conn, new, new_cat, 1, name='new.bin')
        self.assertEqual(result, {'generation': 2, 'ready': 4})
        self.assertEqual(
            sorted(os.listdir(h.target)),
            [f'gen2-rev{r}.bin' for r in range(5, 9)])
        info, fd = pair_request(conn, 8)
        self.assertEqual((info['generation'], info['revision']), (2, 8))
        self.assertEqual(read_all(fd), new_truth[8][0] + new_truth[8][1])
        os.close(fd)
        info, fd = pair_request(conn, 2)   # only gen 2 has rev 2 now
        self.assertEqual(info['error'], 'pair_unavailable')

    def test_mid_frame_move_completes_within_budget(self):
        # A FIFO paused in the middle of a frame, a move that must kill the
        # verifier, and an acquisition that must answer while the move runs.
        h = self
        conn = h.connect()
        n = 256
        old, old_cat, _ = build_bundle([(r, n) for r in range(1, 5)])
        self.assertEqual(h.publish_file(conn, old, old_cat, 0),
                         ({'generation': 1, 'ready': 4}, None))
        new, new_cat, new_truth = build_bundle(
            [(r, n) for r in range(10, 15)], seed=5)
        fifo = h.path('in.fifo')
        os.mkfifo(fifo)
        pub = h.connect()
        box = {}

        def publish():
            box['result'] = exchange(pub, 'publish_bundle', path=fifo,
                                     expected=1,
                                     sha256=sha256_hex(new_cat))
        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        fd = _open_writer(fifo)
        os.write(fd, new[:-3])       # stop mid-frame
        start = time.monotonic()
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertEqual(result, {'moved': True})
        # Only the committed generation is on the target; the candidate is
        # still being restarted, not yet installed.
        self.assertEqual(
            sorted(name for name in os.listdir(h.target)
                   if not name.startswith('cand-')),
            [f'gen1-rev{r}.bin' for r in range(1, 5)])
        self.assertEqual(os.listdir(h.work), [])
        info, probe_fd = pair_request(conn, 4)
        self.assertEqual(info['generation'], 1)
        os.close(probe_fd)
        os.write(fd, new[-3:])
        os.close(fd)
        thread.join(30)
        self.assertEqual(box['result'][0], {'generation': 2, 'ready': 5})
        info, pair_fd = pair_request(conn, 14)
        self.assertEqual((info['generation'], info['revision']), (2, 14))
        self.assertEqual(read_all(pair_fd),
                         new_truth[14][0] + new_truth[14][1])
        os.close(pair_fd)
        pub.close()


def _open_writer(path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
            return fd
        except OSError as error:
            if error.errno != getattr(os, 'ENXIO', 6):
                raise
            time.sleep(0.02)
    raise RuntimeError('no FIFO reader appeared')



class RelocatableTests(unittest.TestCase):
    def setUp(self):
        self.n = 32768
        self.h = RelocatableHarness()
        self.addCleanup(self.h.close)

    def test_relocatable_flag_requires_work_volume(self):
        base = tempfile.mkdtemp()
        try:
            address = os.path.join(base, 's.sock')
            source = os.path.join(base, 's.fifo')
            os.mkfifo(source)
            proc = subprocess.run(
                [sys.executable, '-B', SNAPSHOT, address, source,
                 '--bundle-relocatable'],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(os.path.exists(address))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_move_rejects_bad_targets(self):
        conn = self.h.connect()
        # Missing / relative / same filesystem / non-empty / non-directory are
        # all refused before any copying starts.
        for target in (
                'relative/path',
                self.h.path('does-not-exist'),
                str(self.h.base),                  # same filesystem
                self.h.work,                       # the current volume
                self.h.path('broker.sock'),        # not a directory
        ):
            result, _ = exchange(conn, 'move_bundle_work', target=target)
            self.assertEqual(result, {'error': 'bad_request'}, target)
        # A non-empty target on the other filesystem is refused too.
        junk = os.path.join(self.h.target, 'junk')
        Path(junk).write_bytes(b'x')
        result, _ = exchange(conn, 'move_bundle_work', target=self.h.target)
        self.assertEqual(result, {'error': 'bad_request'})
        os.unlink(junk)
        result, _ = exchange(conn, 'move_bundle_work', target=self.h.target)
        self.assertEqual(result, {'moved': True})

    def test_move_without_flag_is_bad_request(self):
        h = RelocatableHarness()
        h.close()
        # A plain --bundle-work broker (no relocatable) is exercised elsewhere;
        # here start the same broker without the flag and check the op.
        base = tempfile.mkdtemp()
        try:
            address = os.path.join(base, 's.sock')
            source = os.path.join(base, 's.fifo')
            os.mkfifo(source)
            work = os.path.join(base, 'work')
            proc = subprocess.Popen(
                [sys.executable, '-B', SNAPSHOT, address, source,
                 '--bundle-work', work],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while not os.path.exists(address):
                    if time.monotonic() > deadline:
                        raise RuntimeError('no start')
                    time.sleep(0.02)
                conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                conn.settimeout(10)
                conn.connect(address)
                target = target_dir()
                try:
                    result, _ = exchange(
                        conn, 'move_bundle_work', target=target)
                    self.assertEqual(result, {'error': 'bad_request'})
                finally:
                    shutil.rmtree(target, ignore_errors=True)
                conn.close()
            finally:
                proc.terminate()
                proc.wait(10)
                proc.stderr.close()
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_move_preserves_generation_trim_and_held_fd(self):
        h = self.h
        conn = h.connect()
        old, old_cat, truth = build_bundle(
            [(r, self.n) for r in range(1, 6)])
        result, _ = h.publish_file(conn, old, old_cat, 0)
        self.assertEqual(result, {'generation': 1, 'ready': 5})
        info, held_fd = pair_request(conn, 5)
        self.assertEqual(info['revision'], 5)
        held_bytes = truth[5][0] + truth[5][1]

        result, _ = exchange(conn, 'trim_bundle', expected=1,
                             min_rev=1, max_rev=2)
        self.assertEqual(result, {'generation': 1, 'removed': 2})

        pid_before = h.proc.pid
        result, _ = exchange(conn, 'move_bundle_work', target=h.target)
        self.assertEqual(result, {'moved': True})
        self.assertEqual(h.proc.pid, pid_before)

        # Empty target now holds the five surviving revision files; the old
        # work directory is empty.
        self.assertEqual(sorted(os.listdir(h.target)),
                         [f'gen1-rev{r}.bin' for r in range(3, 6)])
        self.assertEqual(os.listdir(h.work), [])
        # Same connection still acquires, with the old generation and the
        # same selection semantics (rev 5), from the new volume.
        info, fd = pair_request(conn, 5)
        self.assertEqual((info['generation'], info['revision']), (1, 5))
        self.assertEqual(read_all(fd), held_bytes)
        os.close(fd)
        # Trimmed revisions stay trimmed; the code is unchanged.
        result, _ = exchange(conn, 'trim_bundle', expected=1,
                             min_rev=1, max_rev=2)
        self.assertEqual(result, {'generation': 1, 'removed': 0})
        result, _ = exchange(conn, 'trim_bundle', expected=1,
                             min_rev=1, max_rev=5)
        self.assertEqual(result, {'error': 'would_empty_bundle'})
        # The descriptor delivered before the move still reads its bytes.
        self.assertEqual(read_all(held_fd), held_bytes)
        os.close(held_fd)

    def test_move_while_fifo_candidate_is_paused_mid_frame(self):
        h = self.h
        n = 128
        conn = h.connect()
        old, old_cat, truth = build_bundle([(r, n) for r in range(1, 6)])
        result, _ = h.publish_file(conn, old, old_cat, 0)
        self.assertEqual(result['generation'], 1)
        info, held_fd = pair_request(conn, 3)
        held_bytes = truth[3][0] + truth[3][1]

        new, new_cat, new_truth = build_bundle(
            [(r, n) for r in range(1, 7)], seed=99)
        fifo = h.path('candidate.fifo')
        os.mkfifo(fifo)
        pub_conn = h.connect()
        box = {}

        def publish():
            box['result'] = exchange(pub_conn, 'publish_bundle', path=fifo,
                                     expected=1,
                                     sha256=sha256_hex(new_cat))

        thread = threading.Thread(target=publish, daemon=True)
        thread.start()
        write_fd = self._holder(fifo)
        # Send all but the last two bytes, then stop in the middle of a frame
        # (the last frame block is incomplete).
        os.write(write_fd, new[:-2])
        self.assertTrue(thread.is_alive())

        pid_before = h.proc.pid
        # An acquisition established before the move must answer promptly.
        probe = h.connect()
        start = time.monotonic()
        info, fd = pair_request(probe, 5)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertEqual(info['generation'], 1)
        os.close(fd)

        # Move completes well inside five seconds while the producer is paused.
        start = time.monotonic()
        result, _ = exchange(probe, 'move_bundle_work', target=h.target)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertEqual(result, {'moved': True})
        # Old volume is empty and unreachable to the broker's records.
        self.assertEqual(os.listdir(h.work), [])

        # Old generation is still served from the new volume while the
        # candidate cannot commit yet.
        info, fd = pair_request(conn, 5)
        self.assertEqual((info['generation'], info['revision']), (1, 5))
        self.assertEqual(read_all(fd), truth[5][0] + truth[5][1])
        os.close(fd)

        # Continue on the original write end with the remaining bytes; the
        # producer never reopens and the original publish connection gets
        # exactly one final result.
        os.write(write_fd, new[-2:])
        os.close(write_fd)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box['result'][0], {'generation': 2, 'ready': 6})
        # The committed package now lives on the target volume.
        self.assertEqual(sorted(os.listdir(h.target)),
                         [f'gen2-rev{r}.bin' for r in range(1, 7)])
        info, fd = pair_request(conn, 6)
        self.assertEqual((info['generation'], info['revision']), (2, 6))
        self.assertEqual(read_all(fd), new_truth[6][0] + new_truth[6][1])
        os.close(fd)
        # The earliest descriptor still reads its old bytes.
        self.assertEqual(read_all(held_fd), held_bytes)
        os.close(held_fd)
        self.assertEqual(h.proc.pid, pid_before)
        probe.close()
        pub_conn.close()

    def _holder(self, path):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
                return fd
            except OSError as error:
                if error.errno != getattr(os, 'ENXIO', 6):
                    raise
                time.sleep(0.02)
        raise RuntimeError('FIFO reader never appeared')


if __name__ == '__main__':
    unittest.main(verbosity=2)
