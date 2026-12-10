import os
import subprocess
import sys
import unittest

from demo import connected, digest, main
from snapshot import exchange


class SnapshotTests(unittest.TestCase):
    def test_live_publication(self):
        main()

    def test_clients_have_independent_offsets_and_are_readonly(self):
        with connected() as (client, candidate):
            candidate.write_bytes(b'abc')
            exchange(client, 'publish', expected=0, sha256=digest(b'abc'))
            _, a = exchange(client, 'acquire')
            _, b = exchange(client, 'acquire')
            with os.fdopen(a, 'rb', buffering=0) as left, os.fdopen(b, 'rb', buffering=0) as right:
                self.assertEqual(left.read(2), b'ab')
                self.assertEqual(right.read(), b'abc')
                with self.assertRaises(OSError):
                    os.write(left.fileno(), b'!')

    def test_stale_publish_keeps_active_generation(self):
        with connected() as (client, candidate):
            self.assertIn('error', exchange(client, 'acquire')[0])
            candidate.write_bytes(b'yes')
            exchange(client, 'publish', expected=0, sha256=digest(b'yes'))
            self.assertIn('error', exchange(client, 'publish', expected=0, sha256=digest(b'yes'))[0])
            info, fd = exchange(client, 'acquire')
            with os.fdopen(fd, 'rb') as data:
                self.assertEqual(info['generation'], 1)
                self.assertEqual(data.read(), b'yes')

    def test_independent_process_receives_file_descriptor(self):
        reader = '''
import os
import socket
import sys
from snapshot import exchange
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
    conn.connect(sys.argv[1])
    metadata, fd = exchange(conn, 'acquire')
    with os.fdopen(fd, 'rb') as data:
        assert metadata['generation'] == 1 and data.read() == b'cross-process'
'''
        with connected() as (client, candidate):
            payload = b'cross-process'
            candidate.write_bytes(payload)
            exchange(client, 'publish', expected=0, sha256=digest(payload))
            subprocess.run([sys.executable, '-B', '-c', reader, client.getpeername()], check=True, timeout=5)
