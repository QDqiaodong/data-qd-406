"""Acceptance tests for CAL1 bundle verification and paired acquisition.

The bundle machinery is exercised over the same SOCK_SEQPACKET broker as the
original snapshots: ``publish_bundle`` validates a whole bundle in an isolated
reader child and installs one sealed kernel memfd, while ``acquire_pair``
extracts a single revision's left/right pair into an independent sealed
descriptor.  A FIFO paused before EOF occupies only that reader child, so
other requests keep answering within the operational budget.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
import zlib

from snapshot import (
    Broker,
    Server,
    SEALS,
    exchange,
)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


# -- bundle construction ----------------------------------------------------

def frame_for(axis_bytes, corrupt=False):
    """zlib-compress one axis; optionally corrupt the frame's tail."""
    frame = zlib.compress(axis_bytes)
    if corrupt:
        frame = frame[:-1] + bytes([frame[-1] ^ 0xFF])
    return frame


def build_bundle(specs):
    """Build a valid CAL1 bundle from (rev, n, modes) specifications.

    ``modes`` is (left_state, right_state) where a state of None means a
    healthy frame, 'bad' means a corrupt frame and 'parity_bad' means the
    parity frame itself is corrupt.
    Returns (bundle_bytes, catalog, truth) where truth maps rev -> raw axes.
    """
    directory = []
    blob = bytearray()
    truth = {}
    for rev, n, modes in specs:
        left = bytes(((rev * 7 + i) & 0xFF) for i in range(n))
        right = bytes(((rev * 13 + i * 3) & 0xFF) for i in range(n))
        parity = bytes(a ^ b for a, b in zip(left, right))
        truth[rev] = (left, right)
        frame_l = frame_for(left, corrupt=(modes[0] == 'bad'))
        frame_r = frame_for(right, corrupt=(modes[1] == 'bad'))
        frame_p = frame_for(parity, corrupt=('parity_bad' in modes))
        directory.append([
            rev, n,
            [len(frame_l), len(frame_r), len(frame_p)],
            [sha256_hex(left), sha256_hex(right), sha256_hex(parity)],
        ])
        blob += frame_l + frame_r + frame_p
    catalog = json.dumps(directory, separators=(',', ':')).encode('utf-8')
    header = b'CAL1' + struct.pack('<I', len(catalog))
    return header + catalog + bytes(blob), catalog, truth


def feed_to_fifo(path, data, delay=0.0):
    fd = os.open(path, os.O_WRONLY)
    try:
        if delay:
            time.sleep(delay)
        view = memoryview(data)
        while view:
            written = os.write(fd, view[:65536])
            view = view[written:]
    finally:
        os.close(fd)


class FifoHolder:
    """Keep a FIFO write end open and feed bytes incrementally."""

    def __init__(self, path):
        self.path = path
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._open, daemon=True)
        self.thread.start()
        if not self.ready.wait(5):
            raise RuntimeError('FIFO writer never opened')

    def _open(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                self.fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
                flags = fcntl.fcntl(self.fd, fcntl.F_GETFL)
                fcntl.fcntl(self.fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
                self.ready.set()
                return
            except OSError as exc:
                if exc.errno != getattr(os, 'ENXIO', 6):
                    raise
                time.sleep(0.02)
        raise RuntimeError('no FIFO reader appeared')

    def write(self, data):
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view[:65536])
            view = view[written:]

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


def async_exchange(conn, op, **fields):
    box = {}

    def runner():
        try:
            box['result'] = exchange(conn, op, **fields)
        except BaseException as exc:  # surface every failure to the test
            box['error'] = repr(exc)

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    return thread, box


class Harness:
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.address = str(base / 'broker.sock')
        self.source = str(base / 'source.fifo')
        os.mkfifo(self.source)
        self.broker = Broker(self.source)
        self.server = Server(self.address, self.broker)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={'poll_interval': .02}
        )
        self.thread.start()

    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        conn.settimeout(10)
        deadline = time.monotonic() + 5
        while True:
            try:
                conn.connect(self.address)
                return conn
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def path(self, name):
        return str(Path(self.directory.name) / name)

    def close(self):
        self.server.shutdown()
        self.thread.join()
        self.broker.close()
        self.directory.cleanup()


def publish_bundle_file(h, conn, bundle_bytes, expected, catalog=None,
                        name='bundle.bin'):
    path = h.path(name)
    Path(path).write_bytes(bundle_bytes)
    digest = sha256_hex(catalog if catalog is not None
                        else _catalog_of(bundle_bytes))
    return exchange(conn, 'publish_bundle', path=path,
                    expected=expected, sha256=digest)


def _catalog_of(bundle_bytes):
    length = struct.unpack('<I', bundle_bytes[4:8])[0]
    return bundle_bytes[8:8 + length]


def pair_request(conn, lmin, lmax, lrepair, rmin, rmax, rrepair):
    return exchange(
        conn, 'acquire_pair',
        left=[lmin, lmax, lrepair],
        right=[rmin, rmax, rrepair],
    )


def read_fd(fd):
    with os.fdopen(os.dup(fd), 'rb') as handle:
        return handle.read()


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def tearDown(self):
        self.h.close()

    def test_acceptance_revisions_10_and_20_repair_policy(self):
        h = self.h
        conn = h.connect()
        specs = [
            (10, 256, (None, None)),
            (20, 512, (None, 'bad')),  # right frame corrupt, repairable
        ]
        bundle, catalog, truth = build_bundle(specs)
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog)
        self.assertEqual(result, {'generation': 1, 'ready': 2})

        # Left device accepts 10-20.  Right device allows repair -> rev 20,
        # whose right axis is repaired from the parity frame.
        info, fd = pair_request(conn, 10, 20, True, 10, 20, True)
        self.assertEqual(info['revision'], 20)
        self.assertEqual(info['generation'], 1)
        self.assertEqual(info['left_size'], 512)
        self.assertEqual(info['size'], 1024)
        self.assertEqual(info['left_mode'], 'direct')
        self.assertEqual(info['right_mode'], 'repaired')
        left20, right20 = truth[20]
        pair = read_fd(fd)
        self.assertEqual(pair, left20 + right20)
        self.assertEqual(info['sha256'], sha256_hex(left20 + right20))
        self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS), SEALS)
        with self.assertRaises(OSError):
            os.write(fd, b'x')
        os.close(fd)

        # Right device forbids repair: the only candidate inside its 20-only
        # window is rev 20, whose right axis is repaired -> reject; widening
        # the window lets the fully direct rev 10 be selected instead.
        result, none_fd = pair_request(conn, 10, 20, True, 20, 20, False)
        self.assertEqual(result, {'error': 'pair_unavailable'})
        self.assertIsNone(none_fd)
        info, fd = pair_request(conn, 10, 20, True, 10, 20, False)
        self.assertEqual(info['revision'], 10)
        self.assertEqual((info['left_mode'], info['right_mode']),
                         ('direct', 'direct'))
        left10, right10 = truth[10]
        self.assertEqual(read_fd(fd), left10 + right10)
        os.close(fd)

        # Direct-only left window narrowed to 20 still works when repair is
        # allowed (the left axis of rev 20 itself is direct).
        info, fd = pair_request(conn, 20, 20, False, 10, 20, True)
        self.assertEqual(info['revision'], 20)
        os.close(fd)

    def test_max_common_revision_and_closed_windows(self):
        h = self.h
        conn = h.connect()
        bundle, catalog, truth = build_bundle([
            (1, 64, (None, None)),
            (5, 64, (None, None)),
            (9, 64, (None, None)),
        ])
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog)
        self.assertEqual(result['ready'], 3)

        info, fd = pair_request(conn, 1, 9, True, 3, 7, True)
        self.assertEqual(info['revision'], 5)
        os.close(fd)

        info, fd = pair_request(conn, 5, 5, False, 5, 5, False)
        self.assertEqual(info['revision'], 5)
        os.close(fd)

        result, _ = pair_request(conn, 10, 20, True, 1, 9, True)
        self.assertEqual(result, {'error': 'pair_unavailable'})
        result, _ = pair_request(conn, 6, 9, True, 1, 4, True)
        self.assertEqual(result, {'error': 'pair_unavailable'})

    def test_repair_requires_matching_catalog_digest(self):
        # Parity frame corrupt: neither a single-axis nor any repair can be
        # authenticated, so the revision is unusable while the other survives.
        h = self.h
        conn = h.connect()
        bundle, catalog, truth = build_bundle([
            (10, 128, (None, None)),
            (20, 128, (None, 'bad', 'parity_bad')),
        ])
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog)
        self.assertEqual(result, {'generation': 1, 'ready': 1})
        info, fd = pair_request(conn, 10, 20, True, 10, 20, True)
        self.assertEqual(info['revision'], 10)
        os.close(fd)

    def test_no_usable_revision_and_bad_bundles_keep_previous(self):
        h = self.h
        conn = h.connect()
        good, catalog, _ = build_bundle([(10, 64, (None, None))])
        result, _ = publish_bundle_file(h, conn, good, 0, catalog)
        self.assertEqual(result, {'generation': 1, 'ready': 1})

        # Both axes and parity broken -> no usable revision.
        broken, broken_catalog, _ = build_bundle(
            [(11, 64, ('bad', 'bad'))])
        path = h.path('broken.bin')
        Path(path).write_bytes(broken)
        result, _ = exchange(
            conn, 'publish_bundle', path=path, expected=1,
            sha256=sha256_hex(broken_catalog))
        self.assertEqual(result, {'error': 'no_usable_revision'})

        # Truncated bundle -> bad_bundle.
        for label, payload in (
            ('short', good[:-1]),
            ('header', b'CAL'),
            ('tail', good + b'X'),
            ('magic', b'NOPE' + good[4:]),
        ):
            p = h.path(label + '.bin')
            Path(p).write_bytes(payload)
            cat = _catalog_of(payload) if len(payload) >= 8 else b''
            result, _ = exchange(
                conn, 'publish_bundle', path=p, expected=1,
                sha256=sha256_hex(cat))
            self.assertEqual(result, {'error': 'bad_bundle'}, label)

        # Outer digest mismatch -> bad_bundle.
        p = h.path('digest.bin')
        Path(p).write_bytes(good)
        result, _ = exchange(
            conn, 'publish_bundle', path=p, expected=1,
            sha256='00' * 32)
        self.assertEqual(result, {'error': 'bad_bundle'})

        # The first bundle and its generation are untouched.
        info, fd = pair_request(conn, 10, 10, False, 10, 10, False)
        self.assertEqual((info['generation'], info['revision']), (1, 10))
        os.close(fd)

    def test_stale_busy_and_bad_request(self):
        h = self.h
        conn = h.connect()
        bundle, catalog, _ = build_bundle([(10, 64, (None, None))])
        path = h.path('bundle.bin')
        Path(path).write_bytes(bundle)
        digest = sha256_hex(catalog)

        # Wrong initial generation.
        result, _ = exchange(conn, 'publish_bundle', path=path,
                             expected=5, sha256=digest)
        self.assertEqual(result, {'error': 'stale_bundle'})

        result, _ = exchange(conn, 'publish_bundle', path=path,
                             expected=0, sha256=digest)
        self.assertEqual(result, {'generation': 1, 'ready': 1})

        # Overlapping reads on a FIFO: first stalls, the second is busy even
        # though its generation matches.
        fifo = h.path('stall.fifo')
        os.mkfifo(fifo)
        stalled_conn = h.connect()
        stalled, box = async_exchange(
            stalled_conn, 'publish_bundle', path=fifo, expected=1,
            sha256=digest)
        holder = FifoHolder(fifo)
        time.sleep(0.4)
        self.assertTrue(stalled.is_alive())
        started = time.monotonic()
        result, _ = exchange(conn, 'publish_bundle', path=fifo,
                             expected=1, sha256=digest)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(result, {'error': 'bundle_busy'})

        # A stale generation still reports stale_bundle while a read is busy.
        result, _ = exchange(conn, 'publish_bundle', path=fifo,
                             expected=99, sha256=digest)
        self.assertEqual(result, {'error': 'stale_bundle'})

        holder.close()
        stalled.join(5)
        # The stalled read reaches EOF with no bytes and fails as bad_bundle,
        # leaving generation 1 in place; the gate must reopen afterwards.
        self.assertEqual(box['result'][0], {'error': 'bad_bundle'})
        result, _ = exchange(conn, 'publish_bundle', path=path,
                             expected=1, sha256=digest)
        self.assertEqual(result, {'generation': 2, 'ready': 1})
        stalled_conn.close()

        # Request validation.
        for kwargs in (
            dict(path='relative/path', expected=2, sha256=digest),
            dict(path='/nonexistent/xyz', expected=2, sha256=digest),
            dict(path=path, expected='2', sha256=digest),
            dict(path=path, expected=2, sha256='abc'),
            dict(path=path, expected=2, sha256=digest.upper()),
        ):
            result, _ = exchange(conn, 'publish_bundle', **kwargs)
            self.assertEqual(result, {'error': 'bad_request'}, kwargs)

        directory = h.path('adir')
        os.mkdir(directory)
        result, _ = exchange(conn, 'publish_bundle', path=directory,
                             expected=2, sha256=digest)
        self.assertEqual(result, {'error': 'bad_request'})

        for bad_left, bad_right in (
            ([1, 2], [1, 2, True]),
            ([1, 2, 'yes'], [1, 2, True]),
            ([5, 2, True], [1, 2, True]),
            ([0, 2, True], [1, 2, True]),
            ([1, 70000, True], [1, 2, True]),
        ):
            result, _ = exchange(conn, 'acquire_pair',
                                 left=bad_left, right=bad_right)
            self.assertEqual(result, {'error': 'bad_request'},
                             (bad_left, bad_right))

    def test_pair_unavailable_before_any_bundle(self):
        conn = self.h.connect()
        result, fd = pair_request(conn, 1, 10, True, 1, 10, True)
        self.assertEqual(result, {'error': 'pair_unavailable'})
        self.assertIsNone(fd)

    def test_fifo_stall_keeps_acquisitions_responsive(self):
        h = self.h
        conn = h.connect()
        bundle, catalog, truth = build_bundle([(10, 128, (None, None))])
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog)
        self.assertEqual(result['ready'], 1)
        info_before, old_fd = pair_request(
            conn, 10, 10, False, 10, 10, False)

        # Original snapshot publication so its acquire path can be probed too.
        snapshot = b'legacy-calibration'
        feed = threading.Thread(
            target=feed_to_fifo, args=(h.source, snapshot))
        feed.start()
        exchange(conn, 'publish', expected=0, sha256=sha256_hex(snapshot))
        feed.join(5)

        fifo = h.path('big.fifo')
        os.mkfifo(fifo)
        stalled_conn = h.connect()
        stalled, box = async_exchange(
            stalled_conn, 'publish_bundle', path=fifo, expected=1,
            sha256=sha256_hex(catalog))
        holder = FifoHolder(fifo)
        # Full legal frames delivered, write end still open (no final EOF).
        holder.write(bundle)
        time.sleep(0.4)
        self.assertTrue(stalled.is_alive())

        probe = h.connect()
        started = time.monotonic()
        info, fd = pair_request(probe, 10, 10, True, 10, 10, True)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(info['revision'], 10)
        os.close(fd)

        started = time.monotonic()
        snap_info, snap_fd = exchange(probe, 'acquire')
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(snap_info['generation'], 1)
        with os.fdopen(snap_fd, 'rb') as handle:
            self.assertEqual(handle.read(), snapshot)
        probe.close()

        # One extra trailing byte, then EOF -> reject this publication.
        holder.write(b'X')
        holder.close()
        stalled.join(10)
        self.assertEqual(box['result'][0], {'error': 'bad_bundle'})

        # Same generation retry with the legal bundle commits a new generation.
        result, _ = publish_bundle_file(
            h, conn, bundle, 1, catalog, name='retry.bin')
        self.assertEqual(result, {'generation': 2, 'ready': 1})

        # The descriptor handed out before the update still returns the
        # original pair bytes.
        with os.fdopen(old_fd, 'rb') as handle:
            left10, right10 = truth[10]
            self.assertEqual(handle.read(), left10 + right10)
        info, new_fd = pair_request(conn, 10, 10, False, 10, 10, False)
        self.assertEqual(info['generation'], 2)
        os.close(new_fd)
        stalled_conn.close()

    def test_1024_revisions_validate_and_memory_budget(self):
        # The 64 MiB budget constrains the service process, so drive the real
        # broker entry point as its own process, with the kernel enforcing the
        # virtual-address ceiling the broker is required to live within.
        import resource
        import subprocess
        import sys

        workdir = tempfile.mkdtemp()
        base = Path(workdir)
        address = str(base / 'broker.sock')
        source = str(base / 'source.fifo')
        os.mkfifo(source)
        bundle_path = str(base / 'thousand.bin')
        specs = [(rev, 32, (None, None)) for rev in range(1, 1025)]
        bundle, catalog, truth = build_bundle(specs)
        Path(bundle_path).write_bytes(bundle)

        launcher = base / 'limited_broker.py'
        launcher.write_text(
            'import resource, runpy, sys\n'
            'hard = resource.getrlimit(resource.RLIMIT_AS)[1]\n'
            'resource.setrlimit(resource.RLIMIT_AS, (64 * 1024 * 1024, hard))\n'
            f'sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n'
            f'runpy.run_path({str(Path(__file__).resolve().parent / "snapshot.py")!r},'
            " run_name='__main__')\n"
        )
        broker = subprocess.Popen(
            [sys.executable, '-B', str(launcher), address, source],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 5
            while not Path(address).exists() and time.monotonic() < deadline:
                time.sleep(0.02)

            def connect():
                conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                conn.settimeout(10)
                conn.connect(address)
                return conn

            # Four concurrent local connections: the operational maximum.
            conns = [connect() for _ in range(4)]
            result, _ = exchange(
                conns[0], 'publish_bundle', path=bundle_path,
                expected=0, sha256=sha256_hex(catalog))
            self.assertEqual(result, {'generation': 1, 'ready': 1024})

            # Largest matching revision wins across the full range.
            info, fd = exchange(
                conns[1], 'acquire_pair',
                left=[1, 65535, True], right=[1, 65535, True])
            self.assertEqual(info['revision'], 1024)
            left, right = truth[1024]
            self.assertEqual(read_fd(fd), left + right)
            self.assertEqual(info['sha256'], sha256_hex(left + right))
            os.close(fd)

            info, fd = exchange(
                conns[2], 'acquire_pair',
                left=[500, 500, False], right=[500, 500, False])
            self.assertEqual(info['revision'], 500)
            os.close(fd)

            def vm_value(pid, key):
                for line in open(f'/proc/{pid}/status'):
                    if line.startswith(key):
                        return int(line.split()[1]) * 1024
                raise RuntimeError(f'{key} unavailable')

            # The service process stays inside the 64 MiB user-space virtual
            # address budget while serving the maximum connection count.
            size = vm_value(broker.pid, 'VmSize:')
            self.assertLess(size, 64 * 1024 * 1024,
                            f'service VmSize={size} exceeds 64 MiB')
            for conn in conns:
                conn.close()
        finally:
            broker.terminate()
            try:
                broker.wait(5)
            except subprocess.TimeoutExpired:
                broker.kill()
                broker.wait()
            stderr = broker.stderr.read() if broker.stderr is not None else b''
            # No thread/arena allocation failures may leak to the broker log.
            self.assertNotIn(b"can't start new thread", stderr)
            self.assertNotIn(b'MemoryError', stderr)

    def test_directory_boundary_validation(self):
        h = self.h
        conn = h.connect()
        good, catalog, _ = build_bundle([(10, 32, (None, None))])

        # Declared directory length longer than the actual bytes -> short read
        # at the outer boundary.
        declared = struct.pack('<I', len(catalog) + 5)
        bad = good[:4] + declared + good[8:]
        p = h.path('long-dir.bin')
        Path(p).write_bytes(bad)
        result, _ = exchange(
            conn, 'publish_bundle', path=p, expected=0,
            sha256=sha256_hex(catalog))
        self.assertEqual(result, {'error': 'bad_bundle'})

        # Malformed JSON directory.
        junk = b'not-json'
        bad = b'CAL1' + struct.pack('<I', len(junk)) + junk
        p = h.path('json.bin')
        Path(p).write_bytes(bad)
        result, _ = exchange(
            conn, 'publish_bundle', path=p, expected=0,
            sha256=sha256_hex(junk))
        self.assertEqual(result, {'error': 'bad_bundle'})

        # Duplicate revisions are rejected.
        dup = json.dumps([
            [10, 32, [1, 1, 1], ['00' * 32] * 3],
            [10, 32, [1, 1, 1], ['00' * 32] * 3],
        ]).encode()
        bad = b'CAL1' + struct.pack('<I', len(dup)) + dup
        p = h.path('dup.bin')
        Path(p).write_bytes(bad)
        result, _ = exchange(
            conn, 'publish_bundle', path=p, expected=0,
            sha256=sha256_hex(dup))
        self.assertEqual(result, {'error': 'bad_bundle'})

        # Zero-length directory is an outer boundary error.
        p = h.path('zero.bin')
        Path(p).write_bytes(b'CAL1' + struct.pack('<I', 0))
        result, _ = exchange(
            conn, 'publish_bundle', path=p, expected=0,
            sha256=sha256_hex(b''))
        self.assertEqual(result, {'error': 'bad_bundle'})

    def test_frame_trailing_data_disables_only_that_frame(self):
        # A frame carrying trailing zlib data is unusable, but the revision
        # can still be delivered through parity repair of the other axis.
        h = self.h
        conn = h.connect()
        n = 48
        left = bytes(range(n))
        right = bytes((i * 5) & 0xFF for i in range(n))
        parity = bytes(a ^ b for a, b in zip(left, right))
        frame_l = zlib.compress(left)
        frame_p = zlib.compress(parity)
        # Concatenate a second complete stream: unused_data must fail it.
        frame_r = zlib.compress(right) + zlib.compress(b'extra')
        directory = [[
            30, n,
            [len(frame_l), len(frame_r), len(frame_p)],
            [sha256_hex(left), sha256_hex(right), sha256_hex(parity)],
        ]]
        catalog = json.dumps(directory, separators=(',', ':')).encode()
        bundle = (b'CAL1' + struct.pack('<I', len(catalog)) + catalog
                  + frame_l + frame_r + frame_p)
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog,
                                        name='trailing.bin')
        self.assertEqual(result, {'generation': 1, 'ready': 1})
        info, fd = pair_request(conn, 30, 30, False, 30, 30, True)
        self.assertEqual((info['left_mode'], info['right_mode']),
                         ('direct', 'repaired'))
        self.assertEqual(read_fd(fd), left + right)
        # Forbidding repair removes the only delivery path for the right axis.
        result, _ = pair_request(conn, 30, 30, False, 30, 30, False)
        self.assertEqual(result, {'error': 'pair_unavailable'})
        os.close(fd)


    def test_large_axes_force_multi_transfer_pair_copy(self):
        # 32 KiB axes make a 64 KiB pair descriptor; combined with repair this
        # exercises the kernel copy loop beyond a single small transfer.
        h = self.h
        conn = h.connect()
        n = MAX_AXIS = 32768
        specs = [(40, n, (None, 'bad'))]
        bundle, catalog, truth = build_bundle(specs)
        result, _ = publish_bundle_file(h, conn, bundle, 0, catalog,
                                        name='large.bin')
        self.assertEqual(result, {'generation': 1, 'ready': 1})
        info, fd = pair_request(conn, 40, 40, True, 40, 40, True)
        self.assertEqual(info['revision'], 40)
        self.assertEqual(info['left_size'], n)
        self.assertEqual(info['size'], 2 * n)
        self.assertEqual(info['right_mode'], 'repaired')
        left, right = truth[40]
        self.assertEqual(read_fd(fd), left + right)
        self.assertEqual(info['sha256'], sha256_hex(left + right))
        os.close(fd)


if __name__ == '__main__':
    unittest.main(verbosity=2)
