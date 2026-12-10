"""Publish sealed calibration snapshots over a local Linux socket."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
from threading import Lock

LIMIT = 65536
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


class Broker:
    def __init__(self, candidate):
        self.candidate = Path(candidate)
        self.lock = Lock()
        self.generation = 0
        self.active = None

    def close(self):
        with self.lock:
            if self.active:
                os.close(self.active[0])
                self.active = None

    def publish(self, expected, digest):
        if type(expected) is not int or not isinstance(digest, str):
            raise ValueError('expected generation and digest')
        with self.candidate.open('rb') as source:
            data = source.read(LIMIT + 1)
        if not 1 <= len(data) <= LIMIT or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('candidate size or digest mismatch')
        fd = os.memfd_create('calibration', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            if os.write(fd, data) != len(data):
                raise OSError('short snapshot write')
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
            with self.lock:
                if expected != self.generation:
                    raise ValueError('stale publication generation')
                previous = self.active
                self.active = (os.open(f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC), len(data), digest)
                self.generation += 1
                if previous:
                    os.close(previous[0])
                return {'generation': self.generation}
        finally:
            os.close(fd)

    def acquire(self, client):
        with self.lock:
            if self.active is None:
                raise ValueError('no snapshot published')
            fd, size, digest = self.active
            raw = json.dumps({'generation': self.generation, 'size': size, 'sha256': digest}).encode()
            # Reopen so independent clients do not share a file offset.
            independent = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC)
        try:
            socket.send_fds(client, [raw], [independent])
        finally:
            os.close(independent)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        connection = self.request
        while True:
            raw, _, flags, _ = connection.recvmsg(1024)
            if not raw:
                return
            try:
                if flags & socket.MSG_TRUNC:
                    raise ValueError('request exceeds size limit')
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    raise ValueError('expected request object')
                if obj.get('op') == 'acquire':
                    self.server.broker.acquire(connection)
                    continue
                if obj.get('op') != 'publish':
                    raise ValueError('unknown operation')
                result = self.server.broker.publish(obj.get('expected'), obj.get('sha256'))
            except (ValueError, OSError, RecursionError) as error:
                result = {'error': str(error)}
            connection.sendall(json.dumps(result).encode())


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
        wanted = int(op == 'acquire' and 'error' not in result)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(fds) != wanted:
            raise ValueError('invalid snapshot reply')
        if fds:
            os.set_inheritable(fds[0], False)
        return result, fds[0] if fds else None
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
    try:
        with Server(args.socket, broker) as server:
            try:
                server.serve_forever()
            finally:
                Path(args.socket).unlink(missing_ok=True)
    finally:
        broker.close()


if __name__ == '__main__':
    main()
