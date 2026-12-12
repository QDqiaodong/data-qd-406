"""Acceptance tests for the ``--bundle-work`` volume mode and ``trim_bundle``.

When the broker is given an exclusive work directory, committed CAL1 pairs and
in-flight candidates live as regular files on that volume and are bounded by
its real capacity: an over-full ``publish_bundle`` answers ``storage_full``
and returns the candidate's space before replying.  ``trim_bundle`` removes
still-deliverable revisions of the current generation online, reclaiming
their capacity without changing the bundle compare-and-set code, while
descriptors already delivered to devices keep returning their original bytes.

The sandbox used to run these tests cannot mount a small tmpfs, so the
broker takes an explicit capacity for test purposes; production derives the
same number from ``statvfs`` and enforces it against real ``ENOSPC`` writes.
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

from snapshot import Broker, Server, exchange, SEALS


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def frame_for(axis_bytes):
    return zlib.compress(axis_bytes)


def build_bundle(specs, seed=0):
    """Build a CAL1 bundle; ``specs`` is (rev, n) tuples or (rev, n, modes)."""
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


def pair_request(conn, lmin, lmax, lrepair, rmin, rmax, rrepair):
    return exchange(
        conn, 'acquire_pair',
        left=[lmin, lmax, lrepair], right=[rmin, rmax, rrepair])


def read_all(fd):
    # One fresh read: an independent sealed descriptor is delivered at
    # offset zero for every acquisition.
    handle = os.fdopen(os.dup(fd), 'rb')
    try:
        return handle.read()
    finally:
        handle.close()


class Harness:
    def __init__(self, capacity=None, capacity_bytes=None):
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.address = str(base / 'broker.sock')
        self.source = str(base / 'source.fifo')
        os.mkfifo(self.source)
        self.work = str(base / 'work')
        cap = capacity_bytes if capacity_bytes is not None else capacity
        self.broker = Broker(
            self.source, bundle_work=self.work, work_capacity=cap)
        self.server = Server(self.address, self.broker)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={'poll_interval': .02}, daemon=True)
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

    def publish_file(self, conn, bundle, catalog, expected, name='b.bin'):
        path = self.path(name)
        Path(path).write_bytes(bundle)
        return exchange(conn, 'publish_bundle', path=path, expected=expected,
                        sha256=sha256_hex(catalog))

    def close(self):
        self.server.shutdown()
        self.thread.join()
        self.broker.close()
        self.directory.cleanup()


class LegacyHarness(Harness):
    """The original launch mode: no work directory, memfd-backed bundles."""

    def __init__(self):
        self.directory = tempfile.TemporaryDirectory()
        base = Path(self.directory.name)
        self.address = str(base / 'broker.sock')
        self.source = str(base / 'source.fifo')
        os.mkfifo(self.source)
        self.work = None
        self.broker = Broker(self.source)
        self.server = Server(self.address, self.broker)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={'poll_interval': .02}, daemon=True)
        self.thread.start()


PAIR = 64 * 1024  # two 32 KiB axes


class WorkVolumeTests(unittest.TestCase):
    def setUp(self):
        self.n = 32768

    def test_legacy_mode_rejects_trim_and_keeps_ticket(self):
        h = LegacyHarness()
        try:
            conn = h.connect()
            # trim_bundle is meaningless without a work volume.
            for kwargs in (
                dict(expected=0, min_rev=1, max_rev=10),
                dict(expected=9, min_rev=1, max_rev=10),
            ):
                result, fd = exchange(conn, 'trim_bundle', **kwargs)
                self.assertEqual(result, {'error': 'bad_request'})
                self.assertIsNone(fd)
            # Ordinary bundle publication and acquisition stay on memfds.
            bundle, catalog, _ = build_bundle([(10, 64)])
            result, _ = h.publish_file(conn, bundle, catalog, 0)
            self.assertEqual(result, {'generation': 1, 'ready': 1})
            info, fd = pair_request(conn, 10, 10, False, 10, 10, False)
            self.assertEqual(info['revision'], 10)
            self.assertEqual(
                fcntl.fcntl(fd, fcntl.F_GET_SEALS), SEALS)
            os.close(fd)
        finally:
            h.close()

    def test_ticket_refused_in_work_mode(self):
        h = Harness(capacity_bytes=4 * PAIR)
        try:
            conn = h.connect()
            fifo = h.path('in.fifo')
            os.mkfifo(fifo)
            bundle, catalog, _ = build_bundle([(10, 64)])
            # A malformed ticket and a well-formed one are both bad_request in
            # work mode, for both FIFO and regular sources.
            regular = h.path('b.bin')
            Path(regular).write_bytes(bundle)
            result, _ = exchange(
                conn, 'publish_bundle', path=regular, expected=0,
                sha256=sha256_hex(catalog), ticket='ok-one')
            self.assertEqual(result, {'error': 'bad_request'})
            result, _ = exchange(
                conn, 'publish_bundle', path=fifo, expected=0,
                sha256=sha256_hex(catalog), ticket='bad name!')
            self.assertEqual(result, {'error': 'bad_request'})
            result, _ = exchange(
                conn, 'publish_bundle', path=fifo, expected=0,
                sha256=sha256_hex(catalog), ticket='abc')
            self.assertEqual(result, {'error': 'bad_request'})
        finally:
            h.close()

    def test_storage_full_and_space_returned_before_reply(self):
        # The 80-pair old bundle fits; a 96-pair candidate cannot sit beside
        # it on a 7 MiB volume, then fits after trimming reclaims the space.
        h = Harness(capacity_bytes=7 * 1024 * 1024)
        try:
            conn = h.connect()
            old, old_cat, _ = build_bundle(
                [(r, self.n) for r in range(1, 81)])
            result, _ = h.publish_file(conn, old, old_cat, 0, name='old.bin')
            self.assertEqual(result, {'generation': 1, 'ready': 80})
            self.assertEqual(h.broker._work_used, 80 * PAIR)

            new, new_cat, _ = build_bundle(
                [(r, self.n) for r in range(1, 97)], seed=99)
            new_path = h.path('new.bin')
            Path(new_path).write_bytes(new)
            result, _ = exchange(
                conn, 'publish_bundle', path=new_path, expected=1,
                sha256=sha256_hex(new_cat))
            self.assertEqual(result, {'error': 'storage_full'})
            # The failed candidate leaves nothing behind and the same
            # expected generation remains retryable.
            leftovers = [n for n in os.listdir(h.work)
                         if n.startswith('cand-')]
            self.assertEqual(leftovers, [])
            self.assertEqual(h.broker._work_used, 80 * PAIR)
            # The old package is still served while the new one failed.
            info, fd = pair_request(conn, 1, 80, True, 1, 80, True)
            self.assertEqual((info['generation'], info['revision']), (1, 80))
            os.close(fd)
        finally:
            h.close()

    def test_mid_verification_enospc_reports_storage_full(self):
        # A volume that holds only two pairs rejects a five-pair bundle while
        # the verifier child is writing its third pair.
        h = Harness(capacity_bytes=2 * PAIR)
        try:
            conn = h.connect()
            bundle, catalog, _ = build_bundle(
                [(r, self.n) for r in range(1, 6)])
            path = h.path('big.bin')
            Path(path).write_bytes(bundle)
            result, _ = exchange(
                conn, 'publish_bundle', path=path, expected=0,
                sha256=sha256_hex(catalog))
            self.assertEqual(result, {'error': 'storage_full'})
            self.assertEqual(os.listdir(h.work), [])
            # The same request retries successfully once capacity is raised.
            h.broker._work_capacity = 16 * PAIR
            result, _ = exchange(
                conn, 'publish_bundle', path=path, expected=0,
                sha256=sha256_hex(catalog))
            self.assertEqual(result, {'generation': 1, 'ready': 5})
        finally:
            h.close()

    def test_trim_validation_and_codes(self):
        h = Harness(capacity_bytes=8 * PAIR)
        try:
            conn = h.connect()
            bundle, catalog, _ = build_bundle(
                [(r, 64) for r in (10, 20, 30)])
            result, _ = h.publish_file(conn, bundle, catalog, 0)
            self.assertEqual(result['generation'], 1)

            # Illegal range values.
            for low, high in ((0, 10), (1, 65536), (30, 20),
                              (-1, 10), (1.0, 10)):
                result, _ = exchange(
                    conn, 'trim_bundle', expected=1,
                    min_rev=low, max_rev=high)
                self.assertEqual(result, {'error': 'bad_request'}, (low, high))
            # Non-integer types.
            result, _ = exchange(
                conn, 'trim_bundle', expected='1', min_rev=10, max_rev=10)
            self.assertEqual(result, {'error': 'bad_request'})
            # Wrong bundle code.
            result, _ = exchange(
                conn, 'trim_bundle', expected=99, min_rev=10, max_rev=10)
            self.assertEqual(result, {'error': 'stale_bundle'})
            # Trimming every remaining revision is refused wholesale.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=1, max_rev=65535)
            self.assertEqual(result, {'error': 'would_empty_bundle'})
            # Nothing was removed by the refused call.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=1, max_rev=65535)
            self.assertEqual(result, {'error': 'would_empty_bundle'})
        finally:
            h.close()

    def test_trim_without_bundle_is_pair_unavailable(self):
        h = Harness(capacity_bytes=8 * PAIR)
        try:
            conn = h.connect()
            result, _ = exchange(
                conn, 'trim_bundle', expected=0, min_rev=1, max_rev=10)
            self.assertEqual(result, {'error': 'pair_unavailable'})
        finally:
            h.close()

    def test_trim_reclaims_space_and_restricts_acquisition(self):
        h = Harness(capacity_bytes=8 * 1024 * 1024)
        try:
            conn = h.connect()
            old, old_cat, truth = build_bundle(
                [(r, self.n) for r in range(1, 81)])
            result, _ = h.publish_file(conn, old, old_cat, 0, name='old.bin')
            self.assertEqual(result, {'generation': 1, 'ready': 80})

            # A device holds revision 80's independent descriptor.
            info, held_fd = pair_request(
                conn, 80, 80, False, 80, 80, False)
            self.assertEqual(info['revision'], 80)
            held_bytes = truth[80][0] + truth[80][1]

            free_before = (h.broker._work_capacity
                           - h.broker._work_used)
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=17, max_rev=80)
            self.assertEqual(result, {'generation': 1, 'removed': 64})
            gained = ((h.broker._work_capacity - h.broker._work_used)
                      - free_before)
            # 64 pairs * 64 KiB = 4 MiB, at least the required 3.75 MiB.
            self.assertGreaterEqual(gained, int(3.75 * 1024 * 1024))
            self.assertEqual(gained, 64 * PAIR)
            self.assertEqual(h.broker._work_used, 16 * PAIR)

            # Repeating the same range removes nothing and keeps the code.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=17, max_rev=80)
            self.assertEqual(result, {'generation': 1, 'removed': 0})

            # A window that only accepts the now-removed revision 80 fails.
            result, none_fd = pair_request(
                conn, 80, 80, True, 80, 80, True)
            self.assertEqual(result, {'error': 'pair_unavailable'})
            self.assertIsNone(none_fd)
            # A wide window falls back to the greatest remaining revision.
            info, fd = pair_request(
                conn, 1, 65535, True, 1, 65535, True)
            self.assertEqual((info['generation'], info['revision']), (1, 16))
            os.close(fd)
            # The removed revisions' work files are gone; the rest remain.
            remaining = sorted(os.listdir(h.work))
            self.assertEqual(len(remaining), 16)
            self.assertNotIn('gen1-rev80.bin', remaining)
            self.assertIn('gen1-rev16.bin', remaining)

            # The descriptor delivered before the trim still serves its bytes.
            self.assertEqual(read_all(held_fd), held_bytes)
            os.close(held_fd)

            # The released capacity now admits the previously-full bundle.
            new, new_cat, new_truth = build_bundle(
                [(r, self.n) for r in range(1, 97)], seed=99)
            new_path = h.path('new.bin')
            Path(new_path).write_bytes(new)
            result, _ = exchange(
                conn, 'publish_bundle', path=new_path, expected=1,
                sha256=sha256_hex(new_cat))
            self.assertEqual(result, {'generation': 2, 'ready': 96})
        finally:
            h.close()

    def test_replacement_accounting_does_not_leak_capacity(self):
        # Replacing a generation unlinks the previous bundle's files; the used
        # capacity must track only the installed generation so repeated
        # releases do not accumulate phantom usage.
        h = Harness(capacity_bytes=30 * 128)
        try:
            conn = h.connect()
            for generation in range(1, 5):
                bundle, catalog, _ = build_bundle(
                    [(r, 64) for r in range(1, 21)])  # 20 pairs = 2560 B
                path = h.path(f'b{generation}.bin')
                Path(path).write_bytes(bundle)
                result, _ = exchange(
                    conn, 'publish_bundle', path=path,
                    expected=generation - 1,
                    sha256=sha256_hex(catalog))
                self.assertEqual(result['generation'], generation)
                self.assertEqual(h.broker._work_used, 20 * 128)
                # Trim half; the next iteration's full bundle must still fit.
                result, _ = exchange(
                    conn, 'trim_bundle', expected=generation,
                    min_rev=1, max_rev=10)
                self.assertEqual(result['removed'], 10)
                self.assertEqual(h.broker._work_used, 10 * 128)
            # A candidate that genuinely cannot fit is still refused.
            big, big_cat, _ = build_bundle(
                [(r, 64) for r in range(100, 125)])  # 25 pairs
            big_path = h.path('big.bin')
            Path(big_path).write_bytes(big)
            result, _ = exchange(
                conn, 'publish_bundle', path=big_path, expected=4,
                sha256=sha256_hex(big_cat))
            self.assertEqual(result, {'error': 'storage_full'})
        finally:
            h.close()

    def test_new_generation_and_old_fd_persistence(self):
        h = Harness(capacity_bytes=8 * 1024 * 1024)
        try:
            conn = h.connect()
            old, old_cat, old_truth = build_bundle(
                [(r, self.n) for r in range(1, 81)])
            result, _ = h.publish_file(conn, old, old_cat, 0, name='old.bin')
            self.assertEqual(result['generation'], 1)
            info, old_fd = pair_request(
                conn, 80, 80, False, 80, 80, False)
            old_bytes = old_truth[80][0] + old_truth[80][1]

            # Trim most of the old generation to make room.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=17, max_rev=80)
            self.assertEqual(result['removed'], 64)

            new, new_cat, new_truth = build_bundle(
                [(r, self.n) for r in range(1, 97)], seed=99)
            new_path = h.path('new.bin')
            Path(new_path).write_bytes(new)
            result, _ = exchange(
                conn, 'publish_bundle', path=new_path, expected=1,
                sha256=sha256_hex(new_cat))
            self.assertEqual(result, {'generation': 2, 'ready': 96})

            # The previous generation's code can no longer trim the package.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=1, max_rev=10)
            self.assertEqual(result, {'error': 'stale_bundle'})

            # Revision 80 now comes from the new package with different bytes.
            info, new_fd = pair_request(
                conn, 80, 80, False, 80, 80, False)
            self.assertEqual((info['generation'], info['revision']), (2, 80))
            new_bytes = new_truth[80][0] + new_truth[80][1]
            self.assertEqual(read_all(new_fd), new_bytes)
            self.assertNotEqual(new_bytes, old_bytes)
            os.close(new_fd)

            # The earliest descriptor still reads the old revision 80 bytes.
            self.assertEqual(read_all(old_fd), old_bytes)
            os.close(old_fd)
        finally:
            h.close()

    def test_repair_modes_survive_work_mode_and_trim(self):
        h = Harness(capacity_bytes=16 * PAIR)
        try:
            conn = h.connect()
            # rev 20 has a corrupt right axis repaired from parity.
            bundle, catalog, truth = build_bundle([
                (10, 64, (None, None)),
                (20, 64, (None, 'bad')),
                (30, 64, (None, None)),
            ])
            result, _ = h.publish_file(conn, bundle, catalog, 0)
            self.assertEqual(result, {'generation': 1, 'ready': 3})
            info, fd = pair_request(conn, 10, 20, True, 10, 20, True)
            self.assertEqual(info['revision'], 20)
            self.assertEqual(info['right_mode'], 'repaired')
            self.assertEqual(
                read_all(fd), truth[20][0] + truth[20][1])
            os.close(fd)
            # A repair-forbidding device cannot take rev 20.
            result, _ = pair_request(
                conn, 20, 20, True, 20, 20, False)
            self.assertEqual(result, {'error': 'pair_unavailable'})
            # Trim the repaired revision; the direct revisions remain.
            result, _ = exchange(
                conn, 'trim_bundle', expected=1, min_rev=20, max_rev=20)
            self.assertEqual(result, {'generation': 1, 'removed': 1})
            info, fd = pair_request(
                conn, 1, 65535, False, 1, 65535, False)
            self.assertEqual(info['revision'], 30)
            os.close(fd)
        finally:
            h.close()


class FifoWorkTests(unittest.TestCase):
    def setUp(self):
        self.n = 128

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

    def test_paused_fifo_keeps_trim_and_acquire_responsive(self):
        h = Harness(capacity_bytes=8 * PAIR)
        try:
            conn = h.connect()
            bundle, catalog, truth = build_bundle(
                [(r, self.n) for r in range(1, 6)])
            result, _ = h.publish_file(conn, bundle, catalog, 0)
            self.assertEqual(result['generation'], 1)

            fifo = h.path('candidate.fifo')
            os.mkfifo(fifo)
            box = {}
            # The blocking publication gets its own connection, matching the
            # broker's one-connection-per-long-operation concurrency model.
            pub_conn = h.connect()

            def publish():
                box['result'] = exchange(
                    pub_conn, 'publish_bundle', path=fifo, expected=1,
                    sha256=sha256_hex(catalog))

            thread = threading.Thread(target=publish, daemon=True)
            thread.start()
            # The verifier child opens the FIFO read end asynchronously; the
            # holder retries a non-blocking open until that reader is present,
            # so no load-sensitive fixed delay is needed.
            write_fd = self._holder(fifo)
            os.write(write_fd, bundle)  # all bytes, write end held open
            self.assertTrue(thread.is_alive())  # awaiting real EOF

            probe = h.connect()
            # At most four local connections; both operations must answer
            # within two seconds while the candidate FIFO is paused.
            start = time.monotonic()
            info, fd = exchange(
                probe, 'acquire_pair',
                left=[1, 6, True], right=[1, 6, True])
            self.assertLess(time.monotonic() - start, 2.0)
            self.assertEqual(info['revision'], 5)
            os.close(fd)

            start = time.monotonic()
            result, _ = exchange(
                probe, 'trim_bundle', expected=1, min_rev=1, max_rev=2)
            self.assertLess(time.monotonic() - start, 2.0)
            self.assertEqual(result, {'generation': 1, 'removed': 2})
            probe.close()

            # While the writer is still open only the trimmed old package is
            # available; the new generation has not reached EOF yet.
            info, fd = pair_request(
                conn, 5, 5, False, 5, 5, False)
            self.assertEqual(info['generation'], 1)
            os.close(fd)

            os.close(write_fd)  # real EOF -> the candidate commits
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(
                box['result'][0], {'generation': 2, 'ready': 5})
            pub_conn.close()
            info, fd = pair_request(
                conn, 5, 5, False, 5, 5, False)
            self.assertEqual(info['generation'], 2)
            self.assertEqual(
                read_all(fd), truth[5][0] + truth[5][1])
            os.close(fd)
        finally:
            h.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
