"""Acceptance tests for online source switching and watch deliveries.

Concurrency note: a SOCK_SEQPACKET connection must be driven by one thread at
a time.  Whenever a request blocks (a publish waiting for source bytes or a
slow switch trial), any other request that must stay responsive is issued on
its own dedicated connection.  This mirrors how independent operator and
analyzer clients connect to the broker.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

from snapshot import Broker, Server, exchange, recv_delivery


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FifoWriter:
    """Holds a FIFO write end open so a reader blocks instead of seeing EOF."""

    def __init__(self, path):
        self.path = path
        self.ready = threading.Event()
        self.fd = None
        self.thread = threading.Thread(target=self._open, daemon=True)
        self.thread.start()
        if not self.ready.wait(5):
            raise RuntimeError('writer open timed out')

    def _open(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
                self.fd = fd
                break
            except OSError as exc:
                if exc.errno != getattr(os, 'ENXIO', 6):
                    raise
                time.sleep(0.02)
        if self.fd is None:
            raise RuntimeError('no FIFO reader appeared')
        self.ready.set()
        try:
            time.sleep(120)
        except Exception:
            pass

    def write(self, data):
        os.write(self.fd, data)

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


def feed_once(path, data):
    """Open a FIFO write end, write one payload and close it (=> EOF)."""
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def async_call(conn, op, **fields):
    box = {}

    def runner():
        try:
            result, fd = exchange(conn, op, **fields)
            box['result'] = result
            box['fd'] = fd
        except BaseException as exc:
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
        conn.settimeout(5)
        # Under a connection burst the listen backlog can transiently return
        # EAGAIN; retry briefly instead of failing the whole scenario.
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


class SwitchTests(unittest.TestCase):
    def setUp(self):
        self.harness = Harness()

    def tearDown(self):
        self.harness.close()
        zombies = [
            p.name for p in Path('/proc').iterdir()
            if p.name.isdigit() and (p / 'stat').read_text().split()[2] == 'Z'
        ]
        self.assertEqual(zombies, [], f'zombie workers left: {zombies}')

    def test_full_acceptance_flow(self):
        h = self.harness
        # Each long-lived client owns its own connection.
        publisher = h.connect()
        analyzer = h.connect()
        candidate = h.path('candidate')

        # --- generation 1; hold its descriptor for the whole scenario -----
        payload1 = b'gen-one'
        feed = threading.Thread(target=feed_once, args=(h.source, payload1))
        feed.start()
        result, _ = exchange(publisher, 'publish', expected=0,
                             sha256=digest(payload1))
        feed.join(5)
        self.assertEqual(result, {'generation': 1})
        info1, gen1_fd = exchange(publisher, 'acquire')
        self.assertEqual(info1['generation'], 1)

        status = exchange(publisher, 'source_status')[0]
        self.assertEqual(status['epoch'], 1)
        old_pid = status['worker_pid']
        self.assertTrue(Path(f'/proc/{old_pid}').exists())

        # --- pause a publish on the old source; analyzer watches gen 2 -----
        # The stalled publish occupies its own connection, so the publisher
        # connection remains free for control requests.
        pub_stalled = h.connect()
        stalled_writer = FifoWriter(h.source)
        stalled, stalled_box = async_call(
            pub_stalled, 'publish', expected=1, sha256=digest(b'gen-two')
        )
        time.sleep(0.4)
        self.assertTrue(stalled.is_alive())

        analyzer.sendall(json.dumps({'op': 'watch', 'after': 1}).encode())
        ack = json.loads(socket.recv_fds(analyzer, 1024, 1)[0])
        self.assertEqual(ack, {'watching': True})

        # --- bad candidate rejected while the old publish is paused --------
        Path(candidate).write_bytes(b'bad-bytes')
        bad, bad_box = async_call(
            publisher, 'switch_source',
            candidate=candidate, sha256=digest(b'expected-other'),
        )
        bad.join(5)
        self.assertIn('error', bad_box['result'])

        # A slow trial read on a FIFO candidate keeps a switch in flight.
        # The expected digest deliberately mismatches the bytes that will be
        # fed, so the switch is rejected regardless of read/write timing.
        slow_fifo = h.path('slow.fifo')
        os.mkfifo(slow_fifo)
        slow_switch, slow_box = async_call(
            publisher, 'switch_source',
            candidate=slow_fifo, sha256=digest(b'different-than-fed'),
        )
        slow_holder = FifoWriter(slow_fifo)
        time.sleep(0.4)  # trial read is blocked waiting for bytes

        # A separate probe connection stays responsive while the publisher
        # connection is occupied by the in-flight switch.
        probe = h.connect()

        # Overlapping switch is rejected immediately.
        started = time.monotonic()
        busy, _ = exchange(
            probe, 'switch_source',
            candidate=candidate, sha256=digest(b'bad-bytes'),
        )
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(busy, {'error': 'switch_busy'})

        # source_status and acquire stay responsive.
        started = time.monotonic()
        st = exchange(probe, 'source_status')[0]
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(st, {'epoch': 1, 'worker_pid': old_pid})
        info, fd = exchange(probe, 'acquire')
        self.assertEqual(info['generation'], 1)
        os.close(fd)
        probe.close()

        # Release the slow candidate -> digest mismatch -> rejected.
        slow_holder.write(b'pending')
        slow_holder.close()
        slow_switch.join(5)
        self.assertIn('error', slow_box['result'])
        self.assertEqual(exchange(publisher, 'source_status')[0]['epoch'], 1)

        # --- finish the old publish; the watcher gets generation 2 ---------
        stalled_writer.write(b'gen-two')
        stalled_writer.close()
        stalled.join(5)
        self.assertEqual(stalled_box['result'], {'generation': 2})
        delivery, watch_fd = recv_delivery(analyzer)
        self.assertEqual(delivery['generation'], 2)
        with os.fdopen(watch_fd, 'rb') as data:
            self.assertEqual(data.read(), b'gen-two')
        pub_stalled.close()

        # --- pause again, watch gen 3, then take over with a valid source --
        pub_stalled2 = h.connect()
        stalled_writer2 = FifoWriter(h.source)
        stalled2, stalled2_box = async_call(
            pub_stalled2, 'publish', expected=2,
            sha256=digest(b'gen-three-never'),
        )
        time.sleep(0.4)
        self.assertTrue(stalled2.is_alive())
        analyzer.sendall(json.dumps({'op': 'watch', 'after': 2}).encode())
        ack2 = json.loads(socket.recv_fds(analyzer, 1024, 1)[0])
        self.assertEqual(ack2, {'watching': True})

        new_payload = b'new-source-payload'
        Path(candidate).write_bytes(new_payload)
        switch_started = time.monotonic()
        switched, switch_box = async_call(
            publisher, 'switch_source',
            candidate=candidate, sha256=digest(new_payload),
        )
        switched.join(5)
        self.assertLess(time.monotonic() - switch_started, 2.0)
        self.assertEqual(switch_box['result']['epoch'], 2)
        new_pid = switch_box['result']['worker_pid']
        self.assertNotEqual(new_pid, old_pid)

        # The stalled publish is retired on its own connection within 2s, and
        # the old worker exits.
        stalled2.join(2)
        self.assertEqual(stalled2_box['result'],
                         {'error': 'source_retired'})
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and Path(f'/proc/{old_pid}').exists():
            time.sleep(0.02)
        self.assertFalse(Path(f'/proc/{old_pid}').exists(),
                         'old worker did not exit')

        # Feeding the remainder of the old input changes nothing.
        try:
            stalled_writer2.write(b'gen-three-never')
            stalled_writer2.close()
        except OSError:
            pass
        time.sleep(0.3)
        self.assertEqual(exchange(publisher, 'source_status')[0],
                         {'epoch': 2, 'worker_pid': new_pid})
        info, fd = exchange(publisher, 'acquire')
        self.assertEqual(info['generation'], 2)
        os.close(fd)
        pub_stalled2.close()

        # --- publish two generations from the new source ------------------
        gen3 = b'new-gen-three'
        Path(candidate).write_bytes(gen3)
        r3, _ = exchange(publisher, 'publish', expected=2,
                         sha256=digest(gen3))
        self.assertEqual(r3, {'generation': 3})
        # The waiting analyzer receives exactly the first committed one.
        delivery3, watch_fd3 = recv_delivery(analyzer)
        self.assertEqual(delivery3['generation'], 3)
        with os.fdopen(watch_fd3, 'rb') as data:
            self.assertEqual(data.read(), gen3)

        gen4 = b'new-gen-four'
        Path(candidate).write_bytes(gen4)
        r4, _ = exchange(publisher, 'publish', expected=3,
                         sha256=digest(gen4))
        self.assertEqual(r4, {'generation': 4})
        time.sleep(0.3)
        analyzer.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            analyzer.recv(1024)
        analyzer.settimeout(5)

        # Latest generation is normally acquirable; the oldest descriptor
        # still reads generation 1.
        info4, fd4 = exchange(analyzer, 'acquire')
        self.assertEqual(info4['generation'], 4)
        with os.fdopen(fd4, 'rb') as data:
            self.assertEqual(data.read(), gen4)
        with os.fdopen(os.dup(gen1_fd), 'rb') as data:
            self.assertEqual(data.read(), payload1)
        os.close(gen1_fd)

        publisher.close()
        analyzer.close()

    def test_watch_validation_and_disconnect_cancel(self):
        h = self.harness
        client = h.connect()
        self.assertIn('error', exchange(client, 'watch', after=0)[0])
        self.assertIn('error', exchange(client, 'acquire')[0])

        payload = b'once'
        feed = threading.Thread(target=feed_once, args=(h.source, payload))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload))
        feed.join(5)

        self.assertIn('error', exchange(client, 'watch', after=99)[0])
        self.assertIn('error', exchange(client, 'watch', after='1')[0])

        watcher_conn = h.connect()
        watcher_conn.sendall(json.dumps({'op': 'watch', 'after': 1}).encode())
        data, fds, _, _ = socket.recv_fds(watcher_conn, 1024, 1)
        self.assertEqual(json.loads(data), {'watching': True})
        self.assertEqual(fds, [])
        watcher_conn.close()
        time.sleep(0.3)

        other = h.connect()
        got = {}

        def watch_two():
            other.sendall(json.dumps({'op': 'watch', 'after': 1}).encode())
            got['ack'] = json.loads(socket.recv_fds(other, 1024, 1)[0])
            got['delivery'] = recv_delivery(other)

        thread = threading.Thread(target=watch_two)
        thread.start()
        time.sleep(0.3)
        payload2 = b'twice'
        feed2 = threading.Thread(target=feed_once, args=(h.source, payload2))
        feed2.start()
        exchange(client, 'publish', expected=1, sha256=digest(payload2))
        feed2.join(5)
        thread.join(5)
        self.assertEqual(got['ack'], {'watching': True})
        meta, fd = got['delivery']
        self.assertEqual(meta['generation'], 2)
        with os.fdopen(fd, 'rb') as data:
            self.assertEqual(data.read(), payload2)
        client.close()
        other.close()

    def test_switch_validation_errors(self):
        h = self.harness
        client = h.connect()
        payload = b'base'
        feed = threading.Thread(target=feed_once, args=(h.source, payload))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload))
        feed.join(5)

        r, _ = exchange(client, 'switch_source',
                        candidate='relative/path', sha256=digest(payload))
        self.assertIn('error', r)
        r, _ = exchange(client, 'switch_source',
                        candidate='/nonexistent/xyz', sha256=digest(payload))
        self.assertIn('error', r)
        directory = h.path('adir')
        os.mkdir(directory)
        r, _ = exchange(client, 'switch_source',
                        candidate=directory, sha256=digest(payload))
        self.assertIn('error', r)

        candidate = h.path('cand')
        Path(candidate).write_bytes(b'data')
        before = exchange(client, 'source_status')[0]
        r, _ = exchange(client, 'switch_source',
                        candidate=candidate, sha256=digest(b'other'))
        self.assertIn('error', r)
        self.assertEqual(exchange(client, 'source_status')[0], before)
        client.close()

    def test_fifo_candidate_switch_and_publish(self):
        h = self.harness
        client = h.connect()
        payload = b'base'
        feed = threading.Thread(target=feed_once, args=(h.source, payload))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload))
        feed.join(5)

        new_fifo = h.path('new.fifo')
        os.mkfifo(new_fifo)
        new_payload = b'fifo-snapshot'
        feeder = threading.Thread(target=feed_once, args=(new_fifo, new_payload))
        feeder.start()
        result, _ = exchange(client, 'switch_source',
                             candidate=new_fifo, sha256=digest(new_payload))
        feeder.join(5)
        self.assertEqual(result['epoch'], 2)

        feeder2 = threading.Thread(target=feed_once, args=(new_fifo, new_payload))
        feeder2.start()
        result, _ = exchange(client, 'publish', expected=1,
                             sha256=digest(new_payload))
        feeder2.join(5)
        self.assertEqual(result, {'generation': 2})
        client.close()

    def test_switch_completes_within_two_seconds_of_candidate_eof(self):
        h = self.harness
        client = h.connect()
        pub_conn = h.connect()
        payload1 = b'first'
        feed = threading.Thread(target=feed_once, args=(h.source, payload1))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload1))
        feed.join(5)
        old_pid = exchange(client, 'source_status')[0]['worker_pid']

        # A publish is stalled on the old source on its own connection.
        writer = FifoWriter(h.source)
        stalled, box = async_call(
            pub_conn, 'publish', expected=1, sha256=digest(b'never-finishes')
        )
        time.sleep(0.4)
        self.assertTrue(stalled.is_alive())

        # A FIFO candidate is opened by the trial child and stays un-fed.
        cand_fifo = h.path('cand.fifo')
        os.mkfifo(cand_fifo)
        new_payload = b'take-over'
        switch, switch_box = async_call(
            client, 'switch_source',
            candidate=cand_fifo, sha256=digest(new_payload),
        )
        cand_writer = FifoWriter(cand_fifo)
        time.sleep(0.4)
        self.assertTrue(switch.is_alive())

        # Mark the EOF instant: feeding all bytes and closing the write end.
        eof_started = time.monotonic()
        cand_writer.write(new_payload)
        cand_writer.close()
        switch.join(5)
        # Success reply within the 2 second budget.
        self.assertLess(time.monotonic() - eof_started, 2.0)
        self.assertEqual(switch_box['result']['epoch'], 2)

        # The retired publish reply and worker exit also land within budget.
        stalled.join(2)
        self.assertEqual(box['result'], {'error': 'source_retired'})
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and Path(f'/proc/{old_pid}').exists():
            time.sleep(0.02)
        self.assertFalse(Path(f'/proc/{old_pid}').exists())
        writer.close()
        client.close()
        pub_conn.close()

    def test_rejected_switch_lets_pending_publish_finish(self):
        h = self.harness
        client = h.connect()
        pub_conn = h.connect()
        payload1 = b'one'
        feed = threading.Thread(target=feed_once, args=(h.source, payload1))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload1))
        feed.join(5)

        writer = FifoWriter(h.source)
        pending, box = async_call(
            pub_conn, 'publish', expected=1, sha256=digest(b'two')
        )
        time.sleep(0.4)
        candidate = h.path('cand')
        Path(candidate).write_bytes(b'wrong')
        result, _ = exchange(client, 'switch_source',
                             candidate=candidate, sha256=digest(b'nope'))
        self.assertIn('error', result)
        # The pending publish still completes normally after rejection.
        writer.write(b'two')
        writer.close()
        pending.join(5)
        self.assertEqual(box['result'], {'generation': 2})
        client.close()
        pub_conn.close()

    def test_switch_busy_and_responsive_during_trial(self):
        h = self.harness
        client = h.connect()
        probe = h.connect()
        payload = b'base'
        feed = threading.Thread(target=feed_once, args=(h.source, payload))
        feed.start()
        exchange(client, 'publish', expected=0, sha256=digest(payload))
        feed.join(5)

        slow_fifo = h.path('slow.fifo')
        os.mkfifo(slow_fifo)
        slow, box = async_call(
            client, 'switch_source',
            candidate=slow_fifo, sha256=digest(b'different-than-fed'),
        )
        holder = FifoWriter(slow_fifo)
        time.sleep(0.4)
        # The probe connection answers promptly while the trial is blocked.
        started = time.monotonic()
        st = exchange(probe, 'source_status')[0]
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(st['epoch'], 1)
        busy, _ = exchange(probe, 'switch_source',
                           candidate=slow_fifo,
                           sha256=digest(b'different-than-fed'))
        self.assertEqual(busy, {'error': 'switch_busy'})
        holder.write(b'pending')
        holder.close()
        slow.join(5)
        self.assertIn('error', box['result'])
        client.close()
        probe.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
