from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import socket
import tempfile
from threading import Thread

from snapshot import Broker, SEALS, Server, exchange


@contextmanager
def connected():
    with tempfile.TemporaryDirectory() as directory:
        candidate = Path(directory) / 'candidate'
        address = str(Path(directory) / 'broker.sock')
        broker = Broker(candidate)
        with Server(address, broker) as server:
            worker = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
            worker.start()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
                    connection.settimeout(3)
                    connection.connect(address)
                    yield connection, candidate
            finally:
                server.shutdown()
                worker.join()
                broker.close()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    with connected() as (client, candidate):
        candidate.write_bytes(b'first')
        assert exchange(client, 'publish', expected=0, sha256=digest(b'first'))[0] == {'generation': 1}
        previous, old = exchange(client, 'acquire')
        with os.fdopen(old, 'rb') as original:
            candidate.write_bytes(b'second')
            assert 'error' in exchange(client, 'publish', expected=1, sha256=digest(b'wrong'))[0]
            assert exchange(client, 'publish', expected=1, sha256=digest(b'second'))[0] == {'generation': 2}
            candidate.unlink()
            current, new = exchange(client, 'acquire')
            with os.fdopen(new, 'rb') as latest:
                assert (previous['generation'], current['generation']) == (1, 2)
                assert (original.read(), latest.read()) == (b'first', b'second')
                assert fcntl.fcntl(latest.fileno(), fcntl.F_GET_SEALS) == SEALS
        print('Same Unix connection: bad candidate refused; old FD reads first and new sealed FD reads second')


if __name__ == '__main__':
    main()
