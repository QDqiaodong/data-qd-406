"""Acceptance tests for resumable ticketed CAL1 publications.

A ticket names one FIFO publication.  If its verifier process exits before
concluding, the broker replaces it exactly once, resuming from the bytes the
first attempt already staged, while the producer keeps writing through the
original FIFO descriptor.  Debug devices may register with ``acquire_pair`` +
``pending`` to wait for that one publication and receive a pair chosen from
the package it actually commits.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

from snapshot import Broker, SEALS, Server, exchange, MAX_BUNDLE_ENTRIES, MAX_AXIS_BYTES


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _feed_once(path, data):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def frame_for(axis_bytes, corrupt=False):
    frame = zlib.compress(axis_bytes)
    if corrupt:
        frame = frame[:-1] + bytes([frame[-1] ^ 0xFF])
    return frame


def build_bundle(specs):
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


class FifoHolder:
    """Hold a FIFO write end open; feed bytes incrementally and close once."""

    def __init__(self, path):
        self.path = path
        self.ready = threading.Event()
        self.fd = None
        self.thread = threading.Thread(target=self._open, daemon=True)
        self.thread.start()
        if not self.ready.wait(10):
            raise RuntimeError('FIFO writer never opened')

    def _open(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as exc:
                if exc.errno != getattr(os, 'ENXIO', 6):
                    raise
                time.sleep(0.02)
                continue
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
            self.fd = fd
            self.ready.set()
            return
        raise RuntimeError('no FIFO reader appeared')

    def write(self, data):
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view[:65536])
            view = view[written:]

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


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
            target=self.server.serve_forever, kwargs={'poll_interval': .02})
        self.thread.start()

    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        conn.settimeout(15)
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


def async_exchange(conn, op, **fields):
    box = {}

    def runner():
        try:
            box['result'] = exchange(conn, op, **fields)
        except BaseException as exc:
            box['error'] = repr(exc)

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    return thread, box


def recv_until(conn, timeout=10):
    """Receive one packet with a wall-clock bound."""
    conn.settimeout(timeout)
    data, fds, flags, _ = socket.recv_fds(conn, 65536, 4)
    return json.loads(data), fds


def start_pending_wait(conn, left, right, ticket):
    """Send a raw waiting acquire_pair and return the waiting packet + thread.

    The final packet is read later with recv_until on the same connection.
    """
    conn.sendall(json.dumps({
        'op': 'acquire_pair', 'left': left, 'right': right,
        'pending': ticket,
    }).encode())
    packet, fds = recv_until(conn)
    return packet, fds


def finish_async(conn):
    box = {}

    def runner():
        try:
            box['result'] = recv_until(conn, timeout=30)
        except BaseException as exc:
            box['error'] = repr(exc)

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    return thread, box


def read_fd(fd):
    with os.fdopen(os.dup(fd), 'rb') as handle:
        return handle.read()


def wait_dead(pid, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(f'/proc/{pid}/stat') as handle:
                if handle.read().split()[2] == 'Z':
                    return
        except FileNotFoundError:
            return
        time.sleep(0.01)
    raise AssertionError(f'{pid} never exited')


def publish_fifo(h, conn, fifo, expected, catalog, ticket=None,
                 name=None):
    """Issue publish_bundle on a FIFO path built from a catalog digest."""
    digest = sha256_hex(catalog)
    fields = dict(path=fifo, expected=expected, sha256=digest)
    if ticket is not None:
        fields['ticket'] = ticket
    return exchange(conn, 'publish_bundle', **fields)


class TicketedTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def tearDown(self):
        self.h.close()
        zombies = [
            p.name for p in Path('/proc').iterdir()
            if p.name.isdigit() and (p / 'stat').read_text().split()[2] == 'Z'
        ]
        self.assertEqual(zombies, [], f'zombie processes left: {zombies}')

    def test_resume_after_worker_loss_with_pending_waiters(self):
        h = self.h
        control = h.connect()
        # Installation 1: a plainly direct revision.
        old_bundle, old_catalog, old_truth = build_bundle(
            [(10, 128, (None, None))])
        with tempfile.NamedTemporaryFile(dir=h.directory.name,
                                         delete=False) as handle:
            handle.write(old_bundle)
        result, _ = exchange(control, 'publish_bundle',
                             path=handle.name, expected=0,
                             sha256=sha256_hex(old_catalog))
        self.assertEqual(result, {'generation': 1, 'ready': 1})

        # Also a plain snapshot, so the snapshot acquire path can be probed
        # during the verifier replacement.
        snapshot = b'legacy-snapshot'
        feed = threading.Thread(target=_feed_once, args=(h.source, snapshot))
        feed.start()
        self.assertEqual(
            exchange(control, 'publish', expected=0,
                     sha256=sha256_hex(snapshot))[0],
            {'generation': 1})
        feed.join(5)

        # Installation 2 (ticketed FIFO): rev 20 needs its right axis
        # repaired, so a device must allow repair to receive it.
        specs = [(10, 256, (None, None)), (20, 512, (None, 'bad'))]
        bundle, catalog, truth = build_bundle(specs)
        fifo = h.path('new.fifo')
        os.mkfifo(fifo)
        publisher = h.connect()
        publish_thread, publish_box = async_exchange(
            publisher, 'publish_bundle', path=fifo, expected=1,
            sha256=sha256_hex(catalog), ticket='cal-2026_a')
        time.sleep(0.3)
        holder = FifoHolder(fifo)

        status, _ = exchange(control, 'bundle_status', ticket='cal-2026_a')
        self.assertEqual(status['attempt'], 1)
        first_pid = status['pid']
        self.assertIsInstance(first_pid, int)

        repair_device = h.connect()
        strict_device = h.connect()
        wait_threads = []
        for device, allow in ((repair_device, True), (strict_device, False)):
            # Both devices target only the new package's last revision,
            # which needs its right axis repaired; only one may repair.
            packet, fds = start_pending_wait(
                device, [20, 20, False], [20, 20, allow], 'cal-2026_a')
            self.assertEqual(packet, {'waiting': True})
            self.assertEqual(fds, [])
            wait_threads.append(finish_async(device))
        # Let both registrations reach the broker before any result exists.
        time.sleep(0.2)

        # Write the whole legal bundle but keep the write end open: the
        # verifier stages everything and blocks on the final EOF.
        holder.write(bundle)
        time.sleep(0.5)
        self.assertTrue(publish_thread.is_alive())

        status, _ = exchange(control, 'bundle_status', ticket='cal-2026_a')
        self.assertEqual((status['pid'], status['attempt']), (first_pid, 1))

        # Kill the verifier; the broker must replace it and keep the slot.
        broker_pid = os.getpid()  # in-process broker: same service process
        os.kill(first_pid, 9)
        wait_dead(first_pid)
        deadline = time.monotonic() + 5
        second_pid = None
        while time.monotonic() < deadline:
            status, _ = exchange(control, 'bundle_status',
                                 ticket='cal-2026_a')
            if status['attempt'] == 2 and status['pid'] is not None \
                    and status['pid'] != first_pid:
                second_pid = status['pid']
                break
            time.sleep(0.02)
        self.assertIsNotNone(second_pid, 'no replacement verifier appeared')

        # While the writer is still open, ordinary acquisitions promptly see
        # the previously installed bundle; the original broker PID and
        # connection stay valid across the replacement.
        self.assertTrue(Path(f'/proc/{broker_pid}').exists())
        started = time.monotonic()
        info, fd = exchange(control, 'acquire_pair',
                            left=[10, 10, False], right=[10, 10, False])
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual((info['generation'], info['revision']), (1, 10))
        left10, right10 = old_truth[10]
        self.assertEqual(read_fd(fd), left10 + right10)
        os.close(fd)

        started = time.monotonic()
        snap_info, snap_fd = exchange(control, 'acquire')
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(snap_info['generation'], 1)
        self.assertEqual(read_fd(snap_fd), snapshot)
        os.close(snap_fd)

        # Finish the source through the original write end.
        holder.close()
        publish_thread.join(15)
        self.assertFalse(publish_thread.is_alive())
        result = publish_box['result'][0]
        self.assertEqual(result, {'generation': 2, 'ready': 2,
                                  'attempt': 2})

        # The repair-allowing device receives rev 20 from this commit.
        repair_thread, repair_box = wait_threads[0]
        repair_thread.join(10)
        info, fd_list = repair_box['result']
        fd = fd_list[0]
        self.assertEqual(info['generation'], 2)
        self.assertEqual(info['revision'], 20)
        self.assertEqual(info['right_mode'], 'repaired')
        left20, right20 = truth[20]
        self.assertEqual(read_fd(fd), left20 + right20)
        self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS), SEALS)
        os.close(fd)

        # The strict device cannot use rev 20 and must not fall back to the
        # older generation's rev 10.
        strict_thread, strict_box = wait_threads[1]
        strict_thread.join(10)
        self.assertEqual(strict_box['result'][0],
                         {'error': 'pair_unavailable'})
        self.assertEqual(strict_box['result'][1], [])

        # The publication is no longer pending.
        result, _ = exchange(control, 'bundle_status', ticket='cal-2026_a')
        self.assertEqual(result, {'error': 'bundle_not_pending'})
        self.assertFalse(Path(f'/proc/{second_pid}').exists())

    def test_bytes_written_during_handover_are_not_lost(self):
        # The producer keeps the original write end.  Bytes it writes while no
        # verifier is attached must be buffered, not discarded, so the
        # replacement verifier can consume and complete the bundle.
        h = self.h
        control = h.connect()
        fifo = h.path('gap.fifo')
        os.mkfifo(fifo)
        specs = [(5, 256, (None, None)), (9, 512, (None, None))]
        bundle, catalog, truth = build_bundle(specs)
        publisher = h.connect()
        thread, box = async_exchange(
            publisher, 'publish_bundle', path=fifo, expected=0,
            sha256=sha256_hex(catalog), ticket='gap-1')
        time.sleep(0.3)
        holder = FifoHolder(fifo)
        head = len(bundle) // 2
        holder.write(bundle[:head])
        time.sleep(0.4)
        status, _ = exchange(control, 'bundle_status', ticket='gap-1')
        first_pid = status['pid']
        os.kill(first_pid, 9)
        wait_dead(first_pid)
        # Write the remainder immediately, racing the replacement verifier's
        # attach; the broker's held read end keeps these bytes buffered.
        holder.write(bundle[head:])
        holder.close()
        thread.join(15)
        self.assertEqual(box['result'][0],
                         {'generation': 1, 'ready': 2, 'attempt': 2})
        info, fd = exchange(control, 'acquire_pair',
                            left=[9, 9, False], right=[9, 9, False])
        self.assertEqual(info['revision'], 9)
        left9, right9 = truth[9]
        self.assertEqual(read_fd(fd), left9 + right9)
        os.close(fd)

    def test_double_loss_reports_worker_lost_and_releases_slot(self):
        h = self.h
        control = h.connect()
        good, catalog, _ = build_bundle([(10, 64, (None, None))])
        with tempfile.NamedTemporaryFile(dir=h.directory.name,
                                         delete=False) as handle:
            handle.write(good)
        exchange(control, 'publish_bundle', path=handle.name, expected=0,
                 sha256=sha256_hex(catalog))

        fifo = h.path('lost.fifo')
        os.mkfifo(fifo)
        publisher = h.connect()
        spec = [(10, 64, (None, None)), (20, 64, (None, None))]
        bundle, catalog2, _ = build_bundle(spec)
        thread, box = async_exchange(
            publisher, 'publish_bundle', path=fifo, expected=1,
            sha256=sha256_hex(catalog2), ticket='two-loss')
        time.sleep(0.3)
        holder = FifoHolder(fifo)
        holder.write(bundle[:16])

        waiter = h.connect()
        packet, _fds = start_pending_wait(
            waiter, [1, 100, True], [1, 100, True], 'two-loss')
        self.assertEqual(packet, {'waiting': True})
        wthread, wbox = finish_async(waiter)

        for expected_attempt in (1, 2):
            status, _ = exchange(control, 'bundle_status',
                                 ticket='two-loss')
            self.assertEqual(status['attempt'], expected_attempt)
            pid = status['pid']
            self.assertIsInstance(pid, int)
            os.kill(pid, 9)
            wait_dead(pid)
            if expected_attempt == 1:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    status, _ = exchange(control, 'bundle_status',
                                         ticket='two-loss')
                    if status['attempt'] == 2 and status['pid'] is not None:
                        break
                    time.sleep(0.02)

        thread.join(10)
        self.assertEqual(box['result'][0],
                         {'error': 'bundle_worker_lost', 'attempt': 2})
        wthread.join(10)
        self.assertEqual(wbox['result'][0], {'error': 'bundle_failed'})
        self.assertEqual(wbox['result'][1], [])

        status, _ = exchange(control, 'bundle_status', ticket='two-loss')
        self.assertEqual(status, {'error': 'bundle_not_pending'})

        # The old bundle is intact and the slot is free for a new package
        # under the same expected generation.
        info, fd = exchange(control, 'acquire_pair',
                            left=[10, 10, False], right=[10, 10, False])
        self.assertEqual((info['generation'], info['revision']), (1, 10))
        os.close(fd)
        holder.close()  # leftover writer output is discarded

        # The same expected generation may commit another package now that
        # the slot is free, via a fresh FIFO publication.
        fifo2 = h.path('again.fifo')
        os.mkfifo(fifo2)
        bundle2, catalog2, truth2 = build_bundle([(11, 64, (None, None))])
        publisher2 = h.connect()
        thread2, box2 = async_exchange(
            publisher2, 'publish_bundle', path=fifo2, expected=1,
            sha256=sha256_hex(catalog2), ticket='retry-ok')
        time.sleep(0.3)
        holder2 = FifoHolder(fifo2)
        holder2.write(bundle2)
        holder2.close()
        thread2.join(10)
        self.assertEqual(box2['result'][0],
                         {'generation': 2, 'ready': 1, 'attempt': 1})
        info, fd = exchange(control, 'acquire_pair',
                            left=[11, 11, False], right=[11, 11, False])
        self.assertEqual((info['generation'], info['revision']), (2, 11))
        os.close(fd)

    def test_trailing_byte_rejected_after_single_verification(self):
        h = self.h
        control = h.connect()
        fifo = h.path('tail.fifo')
        os.mkfifo(fifo)
        bundle, catalog, _ = build_bundle([(10, 64, (None, None))])
        publisher = h.connect()
        thread, box = async_exchange(
            publisher, 'publish_bundle', path=fifo, expected=0,
            sha256=sha256_hex(catalog), ticket='tail-1')
        time.sleep(0.3)
        holder = FifoHolder(fifo)
        holder.write(bundle + b'X')
        holder.close()
        thread.join(10)
        self.assertEqual(box['result'][0], {'error': 'bad_bundle',
                                            'attempt': 1})
        result, _ = exchange(control, 'bundle_status', ticket='tail-1')
        self.assertEqual(result, {'error': 'bundle_not_pending'})
        # The rejected publication installed nothing: no bundle exists.
        result, _ = exchange(control, 'acquire_pair',
                             left=[10, 10, False], right=[10, 10, False])
        self.assertEqual(result, {'error': 'pair_unavailable'})

    def test_ticket_validation_and_status_rules(self):
        h = self.h
        conn = h.connect()
        fifo = h.path('v.fifo')
        os.mkfifo(fifo)
        regular = h.path('r.bin')
        bundle, catalog, _ = build_bundle([(10, 32, (None, None))])
        Path(regular).write_bytes(bundle)
        digest = sha256_hex(catalog)

        for bad in ('', 'has space', 'has/slash', 'x' * 49, 7, ['a']):
            try:
                result, _ = exchange(conn, 'publish_bundle', path=fifo,
                                     expected=0, sha256=digest,
                                     ticket=bad)
            except Exception:
                result = None
            self.assertEqual(result, {'error': 'bad_request'}, bad)

        # A regular file cannot carry a ticket.
        result, _ = exchange(conn, 'publish_bundle', path=regular,
                             expected=0, sha256=digest, ticket='file-1')
        self.assertEqual(result, {'error': 'bad_request'})

        # Unticketed publication is unaffected and status still validates.
        result, _ = exchange(conn, 'publish_bundle', path=regular,
                             expected=0, sha256=digest)
        self.assertEqual(result, {'generation': 1, 'ready': 1})

        for bad in ('', 'bad ticket', 'x' * 49, 4):
            result, _ = exchange(conn, 'bundle_status', ticket=bad)
            self.assertEqual(result, {'error': 'bad_request'}, bad)
        result, _ = exchange(conn, 'bundle_status', ticket='unknown')
        self.assertEqual(result, {'error': 'bundle_not_pending'})

        # pending must reference a tentatively accepted publication.
        result, _ = exchange(conn, 'acquire_pair', left=[1, 5, True],
                             right=[1, 5, True], pending='unknown')
        self.assertEqual(result, {'error': 'bundle_not_pending'})
        result, _ = exchange(conn, 'acquire_pair', left=[1, 5, True],
                             right=[1, 5, True], pending='bad ticket')
        self.assertEqual(result, {'error': 'bad_request'})

        # A ticket is also a FIFO-only feature, and busy/stale still win.
        result, _ = exchange(conn, 'publish_bundle', path=fifo,
                             expected=9, sha256=digest, ticket='retry-1')
        self.assertEqual(result, {'error': 'stale_bundle'})

    def test_wait_disconnect_cancels_and_leaks_nothing(self):
        h = self.h
        control = h.connect()
        fifo = h.path('cancel.fifo')
        os.mkfifo(fifo)
        bundle, catalog, _ = build_bundle([(3, 128, (None, None))])
        publisher = h.connect()
        thread, box = async_exchange(
            publisher, 'publish_bundle', path=fifo, expected=0,
            sha256=sha256_hex(catalog), ticket='cancel-1')
        time.sleep(0.3)
        holder = FifoHolder(fifo)

        def fd_count():
            return len(os.listdir('/proc/self/fd'))

        baseline = fd_count()
        for _ in range(8):
            device = h.connect()
            packet, _fds = start_pending_wait(
                device, [1, 10, True], [1, 10, True], 'cancel-1')
            self.assertEqual(packet, {'waiting': True})
            device.close()
        time.sleep(0.5)
        # The broker survived the cancellations and is still the responsible
        # process for the untouched publication.
        status, _ = exchange(control, 'bundle_status', ticket='cancel-1')
        self.assertEqual(status['attempt'], 1)
        self.assertIsInstance(status['pid'], int)
        # No descriptor per cancelled registration was retained.
        self.assertLessEqual(fd_count(), baseline + 4)

        holder.write(bundle)
        holder.close()
        thread.join(15)
        self.assertEqual(box['result'][0],
                         {'generation': 1, 'ready': 1, 'attempt': 1})
        self.assertLessEqual(fd_count(), baseline + 4)
        info, fd = exchange(control, 'acquire_pair',
                            left=[3, 3, False], right=[3, 3, False])
        self.assertEqual(info['revision'], 3)
        os.close(fd)

    def test_1024_revisions_32k_axes_survive_worker_loss(self):
        # Maximum shape, 64 MiB virtual-address ceiling on the service
        # process, FIFO paused mid-bundle and its verifier killed once.
        workdir = tempfile.mkdtemp()
        base = Path(workdir)
        address = str(base / 'broker.sock')
        source = str(base / 'source.fifo')
        os.mkfifo(source)
        fifo = str(base / 'big.fifo')
        os.mkfifo(fifo)
        specs = [(rev, MAX_AXIS_BYTES, (None, None))
                 for rev in range(1, MAX_BUNDLE_ENTRIES + 1)]
        bundle, catalog, truth = build_bundle(specs)

        launcher = base / 'limited_broker.py'
        launcher.write_text(
            'import resource, runpy, sys\n'
            'hard = resource.getrlimit(resource.RLIMIT_AS)[1]\n'
            'resource.setrlimit(resource.RLIMIT_AS, (64 * 1024 * 1024, hard))\n'
            f'sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n'
            f'runpy.run_path({str(Path(__file__).resolve().parent / "snapshot.py")!r},'
            " run_name='__main__')\n")
        broker = subprocess.Popen(
            [sys.executable, '-B', str(launcher), address, source],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not Path(address).exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            conn.settimeout(30)
            conn.connect(address)

            publisher = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            publisher.settimeout(30)
            publisher.connect(address)
            publish_thread, box = async_exchange(
                publisher, 'publish_bundle', path=fifo, expected=0,
                sha256=sha256_hex(catalog), ticket='huge-1')
            time.sleep(0.5)
            holder = FifoHolder(fifo)
            holder.write(bundle[:len(bundle) // 2])
            time.sleep(0.5)
            status, _ = exchange(conn, 'bundle_status', ticket='huge-1')
            pid = status['pid']
            os.kill(pid, 9)
            wait_dead(pid)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status, _ = exchange(conn, 'bundle_status', ticket='huge-1')
                if status['attempt'] == 2 and status['pid'] is not None:
                    break
                time.sleep(0.02)
            self.assertEqual(status['attempt'], 2)
            holder.write(bundle[len(bundle) // 2:])
            # Large stall boundary: acquisitions keep answering.
            started = time.monotonic()
            result, _ = exchange(conn, 'acquire')
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertIn('error', result)
            holder.close()
            publish_thread.join(60)
            self.assertEqual(box['result'][0],
                             {'generation': 1, 'ready': 1024,
                              'attempt': 2})
            info, fd = exchange(conn, 'acquire_pair',
                                left=[1, 65535, True], right=[1, 65535, True])
            self.assertEqual(info['revision'], 1024)
            left, right = truth[1024]
            self.assertEqual(read_fd(fd), left + right)
            os.close(fd)

            def vm_value(pid, key):
                for line in open(f'/proc/{pid}/status'):
                    if line.startswith(key):
                        return int(line.split()[1]) * 1024
                raise RuntimeError(key)
            self.assertLess(vm_value(broker.pid, 'VmSize:'),
                            64 * 1024 * 1024)
            conn.close()
            publisher.close()
        finally:
            broker.terminate()
            try:
                broker.wait(10)
            except subprocess.TimeoutExpired:
                broker.kill()
                broker.wait()
            stderr = broker.stderr.read() if broker.stderr else b''
            self.assertNotIn(b'MemoryError', stderr)
            self.assertNotIn(b"can't start new thread", stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
