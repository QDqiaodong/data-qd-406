"""Publish sealed calibration snapshots over a local Linux socket.

The broker keeps the active snapshot in memory and hands out independent
sealed read-only memfds over a ``SOCK_SEQPACKET`` Unix socket.  Each source
path is served by a dedicated worker process: the worker owns the read end
of the source (a regular file or a FIFO) and performs the blocking reads,
so an operator can replace a stalled source online with
``switch_source`` without disturbing established connections.
"""

import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import socketserver
import stat as stat_module
import struct
import tempfile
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
# A publication ticket identifies one resumable FIFO publication; it lets an
# operator inspect the verifier that is currently working on it and lets
# debug devices wait for that one publication to finish.
TICKET_RE = re.compile(r'^[A-Za-z0-9_-]{1,48}\Z')
# Control-channel entries are streamed in small SEQPACKET chunks so every
# message fits comfortably in a Unix socket buffer.
ENTRY_CHUNK = 32
# An accepted ticketed publication is verified at most twice: the original
# verifier plus one automatic replacement after an unexpected exit.
MAX_BUNDLE_ATTEMPTS = 2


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


class StorageFull(BundleError):
    """The bundle work volume cannot stage or install this candidate."""


class VerifierLost(Exception):
    """A bundle verifier exited before reaching a complete conclusion."""


# Returned by _collect_verifier when the publication was abandoned (broker
# shutdown or slot loss) while the verifier was still waiting on the source.
_ABANDONED = object()
# Returned by an internal helper when the candidate must be verified again:
# the online work-volume move killed its verifier (or changed the volume
# underneath it) and the staged prefix lets a fresh attempt resume.
_RETRY = object()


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


def _write_all(fd, data):
    """Write every byte of ``data`` to ``fd``, mapping ENOSPC to StorageFull."""
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view[:65536])
        except OSError as error:
            if error.errno == errno.ENOSPC:
                raise StorageFull('storage_full')
            raise
        view = view[written:]


def _remove_tree(path):
    """Best-effort recursive removal of a work-directory entry."""
    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _empty_dir(path):
    """Remove every entry of ``path`` but keep the directory itself.

    Used when retiring a work volume: the directory stays addressable (so an
    operator can still see that nothing is left) while every byte and every
    entry the broker owned is gone.  Open descriptors on already-unlinked
    files are the caller's responsibility.
    """
    try:
        names = os.listdir(path)
    except OSError:
        return
    for name in names:
        target = os.path.join(path, name)
        try:
            mode = os.lstat(target).st_mode
        except OSError:
            continue
        if stat_module.S_ISDIR(mode):
            _remove_tree(target)
        else:
            try:
                os.unlink(target)
            except OSError:
                pass


def _copy_file(source, destination):
    """Copy one regular file, mapping a full destination to StorageFull."""
    src = os.open(source, os.O_RDONLY | os.O_CLOEXEC)
    try:
        dst = os.open(destination,
                      os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                      0o600)
    except BaseException:
        os.close(src)
        raise
    try:
        remaining = os.fstat(src).st_size
        while remaining:
            try:
                moved = os.copy_file_range(src, dst, remaining)
            except OSError as error:
                if error.errno != errno.EXDEV:
                    raise
                # A cross-filesystem copy (the normal case here) falls back to
                # a bounded user-space copy; only the small broker buffer is
                # ever resident.
                chunk = os.read(src, 65536)
                if not chunk:
                    raise OSError('short copy')
                _write_all(dst, chunk)
                moved = len(chunk)
            if moved <= 0:
                raise OSError('short copy')
            remaining -= moved
    except BaseException as error:
        os.close(src)
        os.close(dst)
        # A target file with only part of its bytes is not restful state: a
        # failed attempt must return every allocated byte before its reply.
        try:
            os.unlink(destination)
        except OSError:
            pass
        if isinstance(error, OSError) and error.errno in (
                errno.ENOSPC, errno.EDQUOT):
            raise StorageFull('storage_full')
        raise
    os.close(src)
    os.close(dst)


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


def _bundle_child_main(path, control_fd, outer_sha, work_dir=None,
                       cand_dir=None):
    """Read and authenticate one bundle in an isolated child process.

    The child never holds broker client sockets and only streams the source;
    a FIFO stalled before EOF therefore blocks this process alone.  In the
    default mode verified pair bytes are written straight into a sealed memfd
    (kernel memory).  With a bundle work directory each deliverable revision
    is instead written to its own regular file on the broker-exclusive work
    volume, so the candidate occupies that volume's real capacity and an
    ENOSPC write is reported as ``storage_full``; the files are unlinked on
    any failure so the failed candidate's space is returned before the reply.
    """
    control = socket.socket(fileno=control_fd)
    source = -1
    store = -1
    work_fds = {}  # rev -> open descriptor on the per-revision work file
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

        if work_dir is None:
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
                    if work_dir is None:
                        for axis in pair:
                            view = memoryview(axis)
                            while view:
                                written = os.write(store, view[:65536])
                                view = view[written:]
                            hasher.update(axis)
                    else:
                        # One regular file per deliverable revision on the
                        # exclusive work volume.  The descriptor is handed to
                        # the broker in the matching entries chunk; the broker
                        # renames the file into place on commit.
                        file_path = os.path.join(cand_dir, f'pair-{rev}.bin')
                        try:
                            work_fd = os.open(
                                file_path,
                                os.O_RDWR | os.O_CREAT | os.O_EXCL
                                | os.O_CLOEXEC, 0o600)
                        except OSError as error:
                            if error.errno == errno.ENOSPC:
                                raise StorageFull('storage_full')
                            raise BundleError('bad_bundle')
                        try:
                            for axis in pair:
                                _write_all(work_fd, axis)
                                hasher.update(axis)
                        except BaseException:
                            os.close(work_fd)
                            work_fds.pop(rev, None)
                            raise
                        work_fds[rev] = work_fd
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

            if work_dir is None:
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
            else:
                # Stream entry chunks with one accompanying work-file
                # descriptor per usable revision in the same order.
                for start in range(0, len(all_entries), ENTRY_CHUNK):
                    chunk = all_entries[start:start + ENTRY_CHUNK]
                    chunk_fds = [work_fds[record['rev']]
                                 for record in chunk if record['usable']]
                    socket.send_fds(
                        control,
                        [json.dumps({'entries': chunk}).encode()],
                        chunk_fds,
                    )
                control.sendall(json.dumps({
                    'done': True, 'size': offset, 'ready': len(usable)
                }).encode())
                # The broker now owns duplicates through SCM_RIGHTS; the
                # child's own copies are closed in the finally block.
        finally:
            for fd in work_fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            if store >= 0:
                os.close(store)
    except StorageFull as error:
        try:
            control.sendall(json.dumps({'error': str(error)}).encode())
        except OSError:
            pass
        _remove_tree(cand_dir)
    except BundleError as error:
        try:
            control.sendall(
                json.dumps({'error': str(error)}).encode()
            )
        except OSError:
            pass
        if work_dir is not None:
            _remove_tree(cand_dir)
    except Exception:
        try:
            control.sendall(json.dumps({'error': 'bad_bundle'}).encode())
        except OSError:
            pass
        if work_dir is not None:
            _remove_tree(cand_dir)
    finally:
        try:
            os.close(source)
        except OSError:
            pass
        control.close()


def _drop_stage(published):
    for key in ('fd', 'keeper'):
        fd = published.get(key)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _open_fifo_read(path):
    """Open a FIFO read end, waiting for the producer's write end.

    The blocking open both waits for a writer and advertises this reader, so
    the producer's non-blocking write end can connect; reads afterwards block
    for bytes as usual.  Opening non-blocking would instead make the first
    read see a spurious EOF before the writer connects.
    """
    return os.open(path, os.O_RDONLY | os.O_CLOEXEC)


def _stage_fill(stage, source, need):
    """Grow the staging memfd to ``need`` bytes from the source.

    ``splice`` moves bytes directly from the FIFO into the staging memfd in
    kernel memory, so even a maximum bundle never enters a verifier's
    user-space address space.  The verifier only ever calls this with a
    ``need`` beyond what an earlier attempt committed; bytes already staged
    are re-authenticated from the stage itself, never re-read from the FIFO.
    """
    have = os.fstat(stage).st_size
    if have > need:
        raise BundleError('bad_bundle')
    if have < need:
        os.lseek(stage, 0, os.SEEK_END)
    while have < need:
        moved = os.splice(source, stage, min(need - have, 65536))
        if moved == 0:
            raise BundleError('bad_bundle')
        have += moved
    return have


def _stage_at(stage, count, offset):
    chunks = []
    while count:
        chunk = os.pread(stage, min(count, 65536), offset)
        if not chunk:
            raise BundleError('bad_bundle')
        chunks.append(chunk)
        offset += len(chunk)
        count -= len(chunk)
    return b''.join(chunks)


def _bundle_verify_child_main(path, stage_path, outer_sha, control_fd):
    """Read and authenticate one ticketed bundle in an isolated child.

    Every byte the child consumes from the source is staged, in order, in the
    inherited memfd before it is interpreted.  A replacement child finds the
    staged prefix through the stage's length: it re-authenticates that prefix
    from the stage alone and only splices source bytes beyond it.  Bytes past
    the stage are never read until the frame they complete has been fully
    staged, so an earlier attempt's death cannot lose source data.
    """
    control = socket.socket(fileno=control_fd)
    source = -1
    stage = -1

    def send(obj, fds=()):
        if fds:
            socket.send_fds(control, [json.dumps(obj).encode()], list(fds))
        else:
            control.sendall(json.dumps(obj).encode())

    try:
        stage = os.open(stage_path, os.O_RDWR | os.O_CLOEXEC)
        source = _open_fifo_read(path)
        # The stage may already hold a prefix committed by an earlier
        # verifier; anything it holds is re-authenticated from the stage and
        # the source is consumed only for bytes beyond it.
        staged = os.fstat(stage).st_size
        if staged < BUNDLE_HEADER_LEN:
            _stage_fill(stage, source, BUNDLE_HEADER_LEN)
            staged = BUNDLE_HEADER_LEN
        header = _stage_at(stage, BUNDLE_HEADER_LEN, 0)
        if header[:4] != BUNDLE_MAGIC:
            raise BundleError('bad_bundle')
        directory_len = struct.unpack('<I', header[4:])[0]
        if not (1 <= directory_len <= MAX_DIRECTORY_LEN):
            raise BundleError('bad_bundle')
        head_end = BUNDLE_HEADER_LEN + directory_len
        if staged < head_end:
            _stage_fill(stage, source, head_end)
            staged = head_end
        entries = _parse_directory(
            _stage_at(stage, directory_len, BUNDLE_HEADER_LEN), outer_sha)

        # A replacement verifier may find the stage part-way through a
        # revision's frame block, or holding a probed trailing byte.  Fill
        # each block to its end; the staged prefix is never re-read.
        cursor = head_end
        for _rev, _axis_len, lengths, _digests in entries:
            cursor += lengths[0] + lengths[1] + lengths[2]
            if cursor > staged:
                # Stage each revision's whole frame block before verifying
                # it; a death mid-way leaves an ordered byte prefix.
                _stage_fill(stage, source, cursor)
                staged = cursor
        total_end = cursor
        if staged > total_end:
            # A previous attempt already staged a byte past the last frame:
            # its trailing-byte conclusion is final and needs no source.
            raise BundleError('bad_bundle')

        store = os.memfd_create(
            'calibration-bundle', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        try:
            offset = 0
            usable = 0
            all_entries = []
            frame_off = head_end
            for rev, axis_len, lengths, digests in entries:
                frame_l = _stage_at(stage, lengths[0], frame_off)
                frame_off += lengths[0]
                frame_r = _stage_at(stage, lengths[1], frame_off)
                frame_off += lengths[1]
                frame_p = _stage_at(stage, lengths[2], frame_off)
                frame_off += lengths[2]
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
                    usable += 1
                all_entries.append({
                    'rev': rev,
                    'n': axis_len,
                    'offset': offset,
                    'usable': pair is not None,
                    'sha256': digest_pair,
                    'left_mode': left_mode,
                    'right_mode': right_mode,
                })
                if pair is not None:
                    offset += 2 * axis_len

            # Outer boundary: the source may only deliver EOF here.  A
            # complete bundle becomes effective only after every write end
            # has closed and a real EOF has been read.  The probe byte (if
            # any) is staged too, so a replacement verifier sees it in the
            # stage instead of mistaking the source for a clean EOF.
            tail_end = total_end
            _stage_fill(stage, source, tail_end)
            reached_eof = os.splice(source, stage, 1) == 0
            if not reached_eof:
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
                send({'entries': all_entries[start:start + ENTRY_CHUNK]})
            send({'done': True, 'size': offset, 'ready': usable}, [sealed])
            os.close(sealed)
        finally:
            if store >= 0:
                os.close(store)
    except BundleError as error:
        try:
            send({'error': str(error)})
        except OSError:
            pass
    except Exception:
        try:
            send({'error': 'bad_bundle'})
        except OSError:
            pass
    finally:
        for fd in (source, stage):
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            control.close()
        except OSError:
            pass


def _open_resumable_source(path, initial):
    """Open a bundle source for a verifier that may be restarted.

    The raw prefix already consumed is held in a broker-owned staging memfd,
    so a replacement child only reads bytes beyond it.  A FIFO is opened
    non-blocking and then switched to blocking: when the one-shot writer is
    still connected this waits for its bytes as usual, while a FIFO whose
    writer has already closed reports EOF immediately instead of hanging on
    the blocking open.  Only a first attempt (``initial``, empty stage) uses a
    blocking open, which waits for the producer to connect.  Returns
    ``(descriptor, is_fifo)``.
    """
    mode = os.stat(path).st_mode
    if stat_module.S_ISFIFO(mode):
        if initial:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        else:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
        return fd, True
    return os.open(path, os.O_RDONLY | os.O_CLOEXEC), False


def _stage_pull(stage, source, need, is_fifo):
    """Grow the staging memfd to ``need`` bytes from the source.

    The stage is the ordered byte prefix already consumed, so a restarted
    verifier fills only what is missing.  A FIFO is drained with ``splice``
    (kernel to kernel); a regular file is copied with ordinary reads.  Either
    way, a short source before ``need`` is an outer boundary error.
    """
    have = os.fstat(stage).st_size
    if have >= need:
        # A restarted attempt may hold more prefix than this call requires;
        # that is exactly the overlap the stage exists for.
        return have
    os.lseek(stage, have, os.SEEK_SET)
    while have < need:
        amount = min(need - have, 65536)
        if is_fifo:
            moved = os.splice(source, stage, amount)
            if moved == 0:
                raise BundleError('bad_bundle')
        else:
            chunk = os.read(source, amount)
            if not chunk:
                raise BundleError('bad_bundle')
            view = memoryview(chunk)
            while view:
                written = os.write(stage, view[:65536])
                view = view[written:]
            moved = len(chunk)
        have += moved
    return have


def _stage_probe(stage, source, at, is_fifo):
    """Fill the stage to ``at`` and return the number of trailing bytes.

    Zero means a real EOF at exactly the end of the bundle; anything else is
    a trailing boundary error.  The probed byte is staged so a later restart
    reaches the same conclusion without re-reading the source.
    """
    _stage_pull(stage, source, at, is_fifo)
    os.lseek(stage, at, os.SEEK_SET)
    if is_fifo:
        return os.splice(source, stage, 1)
    chunk = os.read(source, 1)
    if chunk:
        os.lseek(stage, at, os.SEEK_SET)
        os.write(stage, chunk)
    return len(chunk)


def _bundle_work_child_main(path, stage_fd, outer_sha, control_fd, cand_dir,
                            initial):
    """Authenticate one relocatable-work candidate in an isolated child.

    The child stages every source byte it consumes in the inherited memfd
    before interpreting it, exactly like the resumable ticketed verifier.
    That ordered prefix is what lets the broker kill this child during an
    online work-volume move and start a replacement on the new volume: the
    replacement re-authenticates the prefix from the stage and writes the
    per-revision pair files afresh under its new candidate directory, while
    the original FIFO writer keeps writing where it stopped.
    """
    control = socket.socket(fileno=control_fd)
    source = -1
    work_fds = {}

    def send(obj, fds=()):
        if fds:
            socket.send_fds(control, [json.dumps(obj).encode()], list(fds))
        else:
            control.sendall(json.dumps(obj).encode())

    try:
        stage = stage_fd
        source, is_fifo = _open_resumable_source(path, initial)
        staged = os.fstat(stage).st_size
        if not is_fifo:
            os.lseek(source, staged, os.SEEK_SET)
        if staged < BUNDLE_HEADER_LEN:
            _stage_pull(stage, source, BUNDLE_HEADER_LEN, is_fifo)
            staged = BUNDLE_HEADER_LEN
        header = _stage_at(stage, BUNDLE_HEADER_LEN, 0)
        if header[:4] != BUNDLE_MAGIC:
            raise BundleError('bad_bundle')
        directory_len = struct.unpack('<I', header[4:])[0]
        if not (1 <= directory_len <= MAX_DIRECTORY_LEN):
            raise BundleError('bad_bundle')
        head_end = BUNDLE_HEADER_LEN + directory_len
        if staged < head_end:
            _stage_pull(stage, source, head_end, is_fifo)
            staged = head_end
        entries = _parse_directory(
            _stage_at(stage, directory_len, BUNDLE_HEADER_LEN), outer_sha)
        # Tell the broker the exact upper bound of pair bytes this candidate
        # can need, so an online move can check the target before it starts
        # and a restarted attempt can check the volume before writing.
        send({'begin': {'upper': sum(2 * entry[1] for entry in entries)}})

        # Walk the frame blocks, staging each completely before verifying it.
        # A restarted child finds a partial block in the stage and fills the
        # rest from the source.
        cursor = head_end
        for _rev, _axis_len, lengths, _digests in entries:
            cursor += lengths[0] + lengths[1] + lengths[2]
            if cursor > staged:
                _stage_pull(stage, source, cursor, is_fifo)
                staged = cursor
        total_end = cursor
        if staged > total_end:
            # A prefix byte past the last frame is a trailing boundary error;
            # the stage makes that conclusion stable across restarts.
            raise BundleError('bad_bundle')

        offset = 0
        usable = []
        all_entries = []
        try:
            frame_off = head_end
            for rev, axis_len, lengths, digests in entries:
                frame_l = _stage_at(stage, lengths[0], frame_off)
                frame_off += lengths[0]
                frame_r = _stage_at(stage, lengths[1], frame_off)
                frame_off += lengths[1]
                frame_p = _stage_at(stage, lengths[2], frame_off)
                frame_off += lengths[2]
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
                    file_path = os.path.join(cand_dir, f'pair-{rev}.bin')
                    try:
                        work_fd = os.open(
                            file_path,
                            os.O_RDWR | os.O_CREAT | os.O_EXCL
                            | os.O_CLOEXEC, 0o600)
                    except OSError as error:
                        if error.errno == errno.ENOSPC:
                            raise StorageFull('storage_full')
                        raise BundleError('bad_bundle')
                    try:
                        for axis in pair:
                            _write_all(work_fd, axis)
                            hasher.update(axis)
                    except BaseException:
                        os.close(work_fd)
                        raise
                    work_fds[rev] = work_fd
                    digest_pair = hasher.hexdigest()
                    usable.append(rev)
                all_entries.append({
                    'rev': rev,
                    'n': axis_len,
                    'offset': offset,
                    'usable': pair is not None,
                    'sha256': digest_pair,
                    'left_mode': left_mode,
                    'right_mode': right_mode,
                })
                if pair is not None:
                    offset += 2 * axis_len

            # Outer boundary: only a real EOF may follow the last frame.
            if _stage_probe(stage, source, total_end, is_fifo):
                raise BundleError('bad_bundle')
            if not usable:
                raise BundleError('no_usable_revision')

            for start in range(0, len(all_entries), ENTRY_CHUNK):
                chunk = all_entries[start:start + ENTRY_CHUNK]
                chunk_fds = [work_fds[record['rev']]
                             for record in chunk if record['usable']]
                send({'entries': chunk}, chunk_fds)
            send({'done': True, 'size': offset, 'ready': len(usable)})
        finally:
            for fd in work_fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
    except StorageFull as error:
        try:
            send({'error': str(error)})
        except OSError:
            pass
        _remove_tree(cand_dir)
    except BundleError as error:
        try:
            send({'error': str(error)})
        except OSError:
            pass
        _remove_tree(cand_dir)
    except Exception:
        try:
            send({'error': 'bad_bundle'})
        except OSError:
            pass
        _remove_tree(cand_dir)
    finally:
        try:
            os.close(source)
        except OSError:
            pass
        try:
            control.close()
        except OSError:
            pass


class BundleVerifier:
    """One attempt at verifying a bundle, in an isolated child.

    The child stages every raw source byte it consumes into an inherited
    memfd before interpreting it.  The broker keeps that memfd across
    attempts, so a replacement child re-verifies only from the stage and
    consumes the source only past the last committed checkpoint.  The staging
    memfd is shared, not private, precisely so a dead verifier leaves the
    staged bytes behind for its replacement.  Two callers rely on this: the
    ticketed one-shot publisher in the default mode and the relocatable work
    volume, where an online move restarts the verifier on the target volume.

    ``target`` selects the child body:

    * ``'ticketed'`` — the default-mode one-shot FIFO verifier committed as a
      single sealed memfd; ``keeper_fd`` pins a FIFO read end.
    * ``'work'`` — a relocatable-work verifier writing one file per
      deliverable revision into ``cand_dir`` on the current work volume.
    """

    def __init__(self, path, outer_sha, stage_fd, keeper_fd=None,
                 target='ticketed', cand_dir=None, initial=False):
        self.path = path
        self.outer_sha = outer_sha
        self.stage_fd = stage_fd
        self.keeper_fd = keeper_fd
        self.target = target
        self.cand_dir = cand_dir
        self.initial = initial
        self.pid = None
        self._pidfd = None
        self._control = None
        self._last_fds = []

    def start(self):
        parent_ctrl, child_ctrl = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        parent_ctrl.set_inheritable(False)
        child_ctrl.set_inheritable(False)
        child_ctrl_fd = child_ctrl.detach()
        stage_fd = os.dup(self.stage_fd)
        keeper_fd = os.dup(self.keeper_fd) if self.keeper_fd is not None else -1
        pid = os.fork()
        if pid == 0:
            try:
                parent_ctrl.close()
                # Keep the broker's staging memfd: the child reopens it
                # through /proc while the in-flight attempt may still add
                # bytes for its replacement.  Descriptors are passed as
                # already-detached integers so /proc enumeration cannot
                # close the child's own working descriptors as a side
                # effect of the socket objects' bookkeeping.
                keep = (child_ctrl_fd, stage_fd)
                if keeper_fd >= 0:
                    keep += (keeper_fd,)
                _close_inherited_fds(keep=keep)
                if self.target == 'work':
                    _bundle_work_child_main(
                        self.path, stage_fd, self.outer_sha, child_ctrl_fd,
                        self.cand_dir, self.initial)
                else:
                    _bundle_verify_child_main(
                        self.path, f'/proc/self/fd/{stage_fd}',
                        self.outer_sha, child_ctrl_fd
                    )
            except BaseException:
                os._exit(1)
            os._exit(0)
        # Drop the child's end in the parent; otherwise the parent's own copy
        # keeps the control socket alive after the verifier dies and masks
        # both EOF and the pidfd's meaning.
        os.close(child_ctrl_fd)
        os.close(stage_fd)
        if keeper_fd >= 0:
            os.close(keeper_fd)
        self.pid = pid
        self._control = parent_ctrl
        try:
            self._pidfd = os.pidfd_open(pid)
        except (AttributeError, OSError):
            self._pidfd = None
        return self

    def wait(self, timeout=None):
        """Return the next child message, None on timeout, raise if it died.

        A child death is detected both from the control socket reaching EOF
        and from its pidfd becoming readable.  A final message the child sent
        just before dying is drained before the death is reported, so a
        complete conclusion is never discarded in favour of a retry.
        """
        if timeout is not None:
            deadline = _time.monotonic() + timeout
        while True:
            if timeout is not None:
                wait = max(0.0, deadline - _time.monotonic())
            else:
                wait = None
            ready = [self._control.fileno()]
            if self._pidfd is not None:
                ready.append(self._pidfd)
            readable, _, _ = select.select(ready, [], [], wait)
            if self._control.fileno() in readable:
                data = self._recv_nowait()
                if data is None:
                    continue
                if data == b'':
                    raise VerifierLost()
                return data
            if self._pidfd is not None and self._pidfd in readable:
                # Prefer a queued final message over the death itself.
                try:
                    return self._recv_nowait(strict=True)
                except OSError:
                    raise VerifierLost()
            if timeout is not None and _time.monotonic() >= deadline:
                return None

    def _recv_nowait(self, strict=False):
        # Any FDs accompanying an earlier message have already been
        # collected by the caller via take_fds().
        try:
            data, received, _, _ = socket.recv_fds(
                self._control, 65536, ENTRY_CHUNK, socket.MSG_DONTWAIT
            )
        except (BlockingIOError, InterruptedError):
            if strict:
                raise OSError('control not readable')
            return None
        except OSError:
            if strict:
                raise
            return b''
        self._last_fds = list(received)
        if not data:
            for extra in self._last_fds:
                os.close(extra)
            self._last_fds = []
            if strict:
                raise OSError('control closed')
            return b''
        return data

    def take_fds(self):
        fds, self._last_fds = self._last_fds, []
        return fds

    def kill(self):
        if self._pidfd is not None:
            try:
                signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
            except (AttributeError, OSError, ProcessLookupError):
                pass
        if self.pid is not None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def reap(self):
        if self.pid is None:
            return
        for extra in self._last_fds:
            try:
                os.close(extra)
            except OSError:
                pass
        self._last_fds = []
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        if self._pidfd is not None:
            try:
                os.close(self._pidfd)
            except OSError:
                pass
            self._pidfd = None
        if self._control is not None:
            try:
                self._control.close()
            except OSError:
                pass
            self._control = None

    def close(self):
        if self.pid is None:
            return
        self.kill()
        self.reap()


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


class MemfdBundleStore:
    """The default bundle storage: one sealed memfd for every pair.

    The whole bundle lives in one kernel memfd and each revision record's
    ``offset`` addresses its pair inside it.  Nothing here occupies any
    user-configured work volume, so this mode keeps the original semantics
    byte-for-byte.
    """

    def __init__(self, fd, records):
        self.fd = fd
        self.records = records

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


class WorkBundleStore:
    """Bundle storage backed by regular files on the exclusive work volume.

    Each deliverable revision owns one file holding its left/right pair, so
    trimming a revision closes and unlinks that file and its capacity becomes
    available immediately.  Descriptors already handed to devices are
    independent sealed memfds, so their bytes never depend on these files.
    """

    def __init__(self, work_dir, records):
        self.work_dir = work_dir
        # records maps rev -> record; each record's 'path' names its file and
        # 'fd' the broker's open read-only descriptor on it.
        self.records = records

    def close(self):
        for record in self.records.values():
            fd = record.pop('fd', None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            path = record.pop('path', None)
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass


class Broker:
    def __init__(self, candidate, bundle_work=None, work_capacity=None,
                 relocatable=False):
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
        self.bundle = None  # MemfdBundleStore or WorkBundleStore
        self._bundle_busy = False
        # The relocatable work mode restarts a candidate verifier.  It is a
        # strict extension of --bundle-work and meaningless without it.
        if relocatable and bundle_work is None:
            raise ValueError('relocatable work requires a bundle work volume')
        self.relocatable = relocatable
        # Optional broker-exclusive work volume for bundle data.  When set,
        # committed pairs and in-flight candidate staging live as regular
        # files under this directory and are bounded by its real capacity.
        self.bundle_work = bundle_work
        self._work_capacity = work_capacity
        self._capacity_overrides = {}
        self._work_used = 0
        # The relocatable mode may restart a verifier; the stage that lets it
        # resume is held here while a candidate is in flight.
        self._work_stage = None
        self._active_candidate = None
        self._moving = False
        # Rotating the work volume bumps _move_serial; a candidate attempt
        # that started under an older serial is retired and restarted.
        self._move_serial = 0
        # Acquires that duplicated a work-volume descriptor and are still
        # extracting their pair; a move waits for them before unlinking the
        # old volume so no reference to the old data outlives its reply.
        self._volume_readers = 0
        if bundle_work is not None:
            self._init_work_dir(bundle_work)
        # The one accepted ticketed publication, if any.  ``pid`` is the
        # verifier currently responsible for it (None between attempts) and
        # ``attempt`` the verify ordinal in force.
        self._bundle_pending = None
        self._verifier = None
        self._closing = False
        # Debug devices registered with ``acquire_pair`` + ``pending``.
        self._pair_waiters = {}  # connection -> [entry]

    def _init_work_dir(self, bundle_work):
        """Prepare the exclusive work directory and derive its capacity.

        The directory is created on demand and must remain an ordinary
        directory owned by this broker; leftover candidate directories from an
        earlier interrupted run are cleared because this run owns the volume.
        """
        os.makedirs(bundle_work, exist_ok=True)
        if not os.path.isdir(bundle_work):
            raise ValueError('bundle work path is not a directory')
        if self._work_capacity is None:
            self._work_capacity = self._capacity(bundle_work)
        # The volume is broker-exclusive and only meaningful for this run, so
        # clear broker-owned leftovers (candidate staging dirs and pair files)
        # from an interrupted earlier run without touching anything else.
        for name in os.listdir(bundle_work):
            if name.startswith(('cand-', 'gen')):
                target = os.path.join(bundle_work, name)
                if os.path.isdir(target):
                    _remove_tree(target)
                else:
                    try:
                        os.unlink(target)
                    except OSError:
                        pass

    @staticmethod
    def _volume_capacity(path):
        """The real capacity of the filesystem holding ``path``."""
        stats = os.statvfs(path)
        return stats.f_frsize * stats.f_blocks

    def _capacity(self, path):
        """Capacity used for accounting, honouring a test override.

        Production derives the number from ``statvfs``; tests may pin the
        budget of a particular filesystem by ``st_dev`` in
        ``_capacity_overrides`` so the capacity behaviour is exercised without
        needing a small real mount.
        """
        try:
            device = os.stat(path).st_dev
        except OSError:
            return self._volume_capacity(path)
        if device in self._capacity_overrides:
            return self._capacity_overrides[device]
        return self._volume_capacity(path)

    def close(self):
        with self._cond:
            self._closing = True
            workers = list(self._workers.values())
            active = self.active
            bundle = self.bundle
            verifier = self._verifier
            pending = self._bundle_pending
            self.active = None
            self.bundle = None
            self._bundle_pending = None
            self._verifier = None
            self._workers.clear()
            pair_waiters = [entry for entries in self._pair_waiters.values()
                            for entry in entries]
            self._pair_waiters.clear()
            self._cond.notify_all()
        for entry in pair_waiters:
            entry['done'] = True
            entry['generation'] = None
            entry['error'] = 'bundle_failed'
            fd = entry.get('fd')
            entry['fd'] = None
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            entry['event'].set()
        if verifier is not None:
            verifier.close()
        for worker in workers:
            worker.close()
        if active:
            os.close(active[0])
        if bundle is not None:
            bundle.close()
        if pending is not None:
            _drop_stage(pending)
        if self._work_stage is not None:
            try:
                os.close(self._work_stage)
            except OSError:
                pass
            self._work_stage = None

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

    def publish_bundle(self, path, expected, outer_sha, ticket=None):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise BundleError('bad_request')
        try:
            mode = os.stat(path).st_mode
        except OSError:
            raise BundleError('bad_request')
        regular = stat_module.S_ISREG(mode)
        if not (regular or stat_module.S_ISFIFO(mode)):
            raise BundleError('bad_request')
        if not _is_int(expected) or not isinstance(outer_sha, str) \
                or not HEX64_RE.match(outer_sha):
            raise BundleError('bad_request')
        if ticket is not None and (not isinstance(ticket, str)
                                   or not TICKET_RE.match(ticket)):
            raise BundleError('bad_request')
        # The ticket (and its automatic replacement) is a FIFO feature only;
        # a regular-file bundle has no one-shot writer to protect.
        if ticket is not None and not stat_module.S_ISFIFO(mode):
            raise BundleError('bad_request')
        # The work-volume mode serves ordinary files and resendable FIFOs;
        # the resumable one-shot ticket machinery is exclusive to it.
        if ticket is not None and self.bundle_work is not None:
            raise BundleError('bad_request')

        with self._cond:
            # Compare-and-set is evaluated before the one-reader gate, so a
            # wrong generation always reports stale_bundle.
            if expected != self.bundle_generation:
                return {'error': 'stale_bundle'}
            if self._bundle_busy:
                return {'error': 'bundle_busy'}
            # A move owns the work volume while it copies and swaps it; a new
            # publication may say so explicitly instead of racing the copy.
            if self.relocatable and self._moving:
                return {'error': 'work_busy'}
            self._bundle_busy = True
            published = None
            if ticket is not None:
                # The binding is established now, before the first byte is
                # read, so a status query can always name the responsible
                # verifier.
                try:
                    # Hold one read end for the whole publication.  Without
                    # it, a verifier's death would briefly leave the FIFO
                    # reader-less and the kernel would discard any bytes the
                    # producer had already written past the stage; the
                    # replacement could then never see them.
                    keeper = os.open(
                        path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                except OSError:
                    self._bundle_busy = False
                    raise BundleError('bad_request')
                try:
                    published = {
                        'ticket': ticket,
                        'expected': expected,
                        'outer_sha': outer_sha,
                        'path': path,
                        'fd': os.memfd_create(
                            'calibration-stage',
                            os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING),
                        'keeper': keeper,
                        'attempt': 1,
                    }
                except OSError:
                    os.close(keeper)
                    self._bundle_busy = False
                    raise BundleError('bad_request')
                self._bundle_pending = published

        if ticket is not None:
            try:
                return self._run_ticketed(published)
            finally:
                with self._cond:
                    if self._bundle_pending is published:
                        self._bundle_pending = None
                    self._bundle_busy = False
                    self._cond.notify_all()
                # The committed package is independent of the staging memfd
                # and of the keeper read end; release both in every outcome.
                _drop_stage(published)

        if self.bundle_work is not None:
            return self._run_unticketed_work(path, expected, outer_sha)
        return self._run_unticketed(path, expected, outer_sha)

    def _run_unticketed_work(self, path, expected, outer_sha):
        """Verify a candidate whose pair files live on the work volume.

        The default work mode forks one reader child.  The relocatable mode
        instead runs a *resumable* verifier: it stages raw source bytes in a
        broker-owned memfd so an online move can kill it and restart it on the
        new volume without the one-shot FIFO producer resending anything.  In
        that mode the publication is also registered as the active candidate,
        which is what an incoming ``move_bundle_work`` relocates.
        """
        if not self.relocatable:
            try:
                return self._run_plain_work(path, expected, outer_sha)
            finally:
                with self._cond:
                    self._bundle_busy = False
                    self._cond.notify_all()
        stage = os.memfd_create(
            'calibration-stage', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        # A one-shot FIFO producer keeps writing to its original descriptor.
        # Killing and replacing a verifier briefly leaves the pipe without a
        # reader; this keeper end is what stops the kernel raising EPIPE and
        # discarding the bytes the producer writes in that window.
        keeper = None
        try:
            if stat_module.S_ISFIFO(os.stat(path).st_mode):
                keeper = os.open(
                    path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            keeper = None
        with self._cond:
            self._work_stage = stage
            candidate = {
                'path': path, 'expected': expected, 'outer_sha': outer_sha,
                'stage': stage, 'cand_dir': None, 'keeper': keeper,
                'verifier': None, 'done': False, 'restart': False,
                'upper': 0, 'phase': 'idle',
            }
            self._active_candidate = candidate
        result = None
        try:
            while True:
                with self._cond:
                    # Never begin an attempt while a move owns the volume.
                    while self._moving:
                        self._cond.wait(0.1)
                    mark = self._move_serial
                    candidate['phase'] = 'starting'
                outcome = self._verify_work_attempt(candidate, mark)
                if outcome is _RETRY:
                    with self._cond:
                        candidate['phase'] = 'idle'
                        candidate['cand_dir'] = None
                        candidate['restart'] = False
                        self._cond.notify_all()
                    continue
                if isinstance(outcome, tuple):
                    result = outcome[1]
                else:
                    result = outcome
                break
        finally:
            with self._cond:
                candidate['done'] = True
                if self._active_candidate is candidate:
                    self._active_candidate = None
                if self._work_stage is stage:
                    self._work_stage = None
                self._bundle_busy = False
                self._cond.notify_all()
            for fd in (stage, keeper):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        return result

    def _verify_work_attempt(self, candidate, mark):
        """One attempt at a relocatable work verification.

        Returns ``(generation, reply)`` when the candidate is committed, a
        plain reply dict on an error, or ``_RETRY`` when a concurrent move
        invalidated this attempt (its verifier was killed or the volume under
        it changed).  The staging memfd and the raw byte prefix it holds are
        shared with the attempt, so a restart resumes where the previous one
        stopped.  Each attempt rewrites every pair file from scratch into a
        fresh candidate directory, so no partial pair bytes survive a restart.
        """
        with self._cond:
            work_dir = self.bundle_work
            candidate['phase'] = 'starting'
            # A restarted attempt finds its prefix in the stage and must not
            # block in open waiting for the FIFO producer to reconnect.
            initial = os.fstat(candidate['stage']).st_size == 0
        try:
            cand_dir = tempfile.mkdtemp(prefix='cand-', dir=work_dir)
        except OSError:
            return {'error': 'storage_full'}
        with self._cond:
            candidate['cand_dir'] = cand_dir
        try:
            verifier = BundleVerifier(
                candidate['path'], candidate['outer_sha'],
                candidate['stage'], target='work', cand_dir=cand_dir,
                keeper_fd=candidate['keeper'], initial=initial).start()
        except OSError:
            _remove_tree(cand_dir)
            return {'error': 'bad_bundle'}
        with self._cond:
            if candidate['done']:
                verifier.close()
                _remove_tree(cand_dir)
                return {'error': 'bundle_failed'}
            candidate['verifier'] = verifier
            candidate['phase'] = 'running'
            candidate['restart'] = False
        entries = None
        error = None
        done = None
        work_fds = []
        capacity_checked = False
        restarting = False
        try:
            while True:
                try:
                    data = verifier.wait(timeout=0.05)
                except VerifierLost:
                    # The child exited without a conclusion.  During a move
                    # that is exactly how an attempt is restarted; otherwise
                    # the candidate is lost like any other abandoned verifier.
                    with self._cond:
                        restarting = candidate.get('restart') \
                            or mark != self._move_serial
                        candidate['restart'] = False
                    for fd in work_fds:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    for extra in verifier.take_fds():
                        os.close(extra)
                    _remove_tree(cand_dir)
                    return _RETRY if restarting else {'error': 'bad_bundle'}
                if data is None:
                    # Waiting on a paused source is normal, but a move rotates
                    # the volume underneath an attempt that must restart on
                    # the target.
                    with self._cond:
                        restarting = candidate.get('restart') \
                            or mark != self._move_serial
                    if restarting:
                        verifier.close()
                        with self._cond:
                            candidate['restart'] = False
                        for fd in work_fds:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                        for extra in verifier.take_fds():
                            os.close(extra)
                        _remove_tree(cand_dir)
                        return _RETRY
                    continue
                try:
                    message = json.loads(data)
                    if not isinstance(message, dict):
                        raise ValueError
                except (ValueError, json.JSONDecodeError):
                    for extra in verifier.take_fds():
                        os.close(extra)
                    error = 'bad_bundle'
                    break
                if 'begin' in message:
                    # The verifier knows the candidate's exact pair upper
                    # bound, so a candidate that cannot fit the current volume
                    # is refused before a single pair file is written.  A
                    # move that completes concurrently invalidates this
                    # attempt; the retry re-checks the target from scratch.
                    upper = message['begin'].get('upper') \
                        if isinstance(message['begin'], dict) else None
                    if _is_int(upper):
                        with self._cond:
                            candidate['upper'] = upper
                            stale = mark != self._move_serial
                            room = self._work_capacity - self._work_used
                        if stale:
                            verifier.close()
                            for fd in work_fds:
                                try:
                                    os.close(fd)
                                except OSError:
                                    pass
                            for extra in verifier.take_fds():
                                os.close(extra)
                            _remove_tree(cand_dir)
                            return _RETRY
                        if upper > room:
                            verifier.close()
                            for fd in work_fds:
                                try:
                                    os.close(fd)
                                except OSError:
                                    pass
                            capacity_checked = True
                            break
                    continue
                if 'error' in message:
                    # A reported rejection is a conclusion.  A child killed by
                    # a move cannot report, so this path means the bundle
                    # itself is unusable and is never retried.
                    code = message['error']
                    error = code if isinstance(code, str) else 'bad_bundle'
                    for extra in verifier.take_fds():
                        os.close(extra)
                    break
                if 'entries' in message:
                    if not isinstance(message['entries'], list):
                        error = 'bad_bundle'
                        break
                    entries = entries or []
                    entries.extend(message['entries'])
                    work_fds.extend(verifier.take_fds())
                    continue
                if message.get('done'):
                    done = message
                    if not _is_int(done.get('size')) or \
                            not _is_int(done.get('ready')):
                        error = 'bad_bundle'
                    work_fds.extend(verifier.take_fds())
                    break
                error = 'bad_bundle'
                break
        finally:
            verifier.reap()
            with self._cond:
                if candidate['verifier'] is verifier:
                    candidate['verifier'] = None

        if capacity_checked:
            _remove_tree(cand_dir)
            return {'error': 'storage_full'}
        if error is not None:
            for fd in work_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            _remove_tree(cand_dir)
            return {'error': error}

        by_rev = {}
        ready = 0
        for record in entries or ():
            if record['usable']:
                by_rev[record['rev']] = record
                ready += 1
        if not done or not ready or len(work_fds) != ready:
            for fd in work_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            _remove_tree(cand_dir)
            return {'error': 'bad_bundle'}

        generation, result = self._commit_work_bundle(
            expected=candidate['expected'], cand_dir=cand_dir,
            entries=entries, work_fds=work_fds, size=done['size'],
            ready=ready, candidate=candidate, mark=mark)
        if generation is None and result is _RETRY:
            return _RETRY
        return (generation, result) if generation is not None else result

    def _run_plain_work(self, path, expected, outer_sha):
        """Verify a candidate whose pair files live on the work volume."""
        cand_dir = tempfile.mkdtemp(
            prefix='cand-', dir=self.bundle_work)
        parent_ctrl, child_ctrl = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        parent_ctrl.set_inheritable(False)
        child_ctrl.set_inheritable(False)
        try:
            pid = os.fork()
        except BaseException:
            parent_ctrl.close()
            child_ctrl.close()
            _remove_tree(cand_dir)
            with self._cond:
                self._bundle_busy = False
            raise
        if pid == 0:
            try:
                parent_ctrl.close()
                # Drop every broker socket; the child only needs its control
                # channel, the source and the work directory it writes to.
                _close_inherited_fds(keep=(child_ctrl.fileno(),))
                _bundle_child_main(
                    path, child_ctrl.fileno(), outer_sha,
                    work_dir=self.bundle_work, cand_dir=cand_dir)
            except BaseException:
                os._exit(1)
            os._exit(0)
        child_ctrl.close()
        # Entry records arrive in chunks; usable entries carry one work-file
        # descriptor each, in the same order.
        entries = []
        work_fds = []
        done = None
        error = None
        try:
            while error is None:
                try:
                    data, received, _, _ = socket.recv_fds(
                        parent_ctrl, 65536, ENTRY_CHUNK
                    )
                except OSError:
                    error = 'bad_bundle'
                    break
                if not data:
                    error = 'bad_bundle'
                    break
                try:
                    message = json.loads(data)
                    if not isinstance(message, dict):
                        raise ValueError
                except (ValueError, json.JSONDecodeError):
                    for extra in received:
                        os.close(extra)
                    error = 'bad_bundle'
                    break
                if 'error' in message:
                    code = message['error']
                    if not isinstance(code, str):
                        code = 'bad_bundle'
                    for extra in received:
                        os.close(extra)
                    error = code
                    break
                if 'entries' in message:
                    if not isinstance(message['entries'], list):
                        for extra in received:
                            os.close(extra)
                        error = 'bad_bundle'
                        break
                    usable_in_chunk = [record for record in message['entries']
                                       if record.get('usable')]
                    if len(received) != len(usable_in_chunk):
                        for extra in received:
                            os.close(extra)
                        error = 'bad_bundle'
                        break
                    entries.extend(message['entries'])
                    work_fds.extend(received)
                    continue
                if message.get('done'):
                    done = message
                    if received:
                        for extra in received:
                            os.close(extra)
                        error = 'bad_bundle'
                    break
                error = 'bad_bundle'
                break
        finally:
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass

        try:
            if error is not None:
                # The child already unlinks its files on failure, but make
                # the reclamation unconditional: a verifier killed mid-write
                # must still return every byte of the candidate before this
                # reply leaves the broker.
                for fd in work_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                _remove_tree(cand_dir)
                return {'error': error}

            by_rev = {}
            ready = 0
            cursor = 0
            for record in entries:
                if record['usable']:
                    by_rev[record['rev']] = record
                    ready += 1
                    cursor += 1
            if ready != done['ready'] or not ready \
                    or len(work_fds) != ready:
                for fd in work_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                _remove_tree(cand_dir)
                return {'error': 'bad_bundle'}

            generation, result = self._commit_work_bundle(
                expected, cand_dir, entries, work_fds, done['size'], ready)
            if generation is None:
                # CAS moved while the read was in flight: the candidate never
                # installs, so release its whole working set.
                return result
            return result
        finally:
            try:
                parent_ctrl.close()
            except OSError:
                pass

    def _commit_work_bundle(self, expected, cand_dir, entries, work_fds,
                            size, ready, candidate=None, mark=None):
        """Capacity-check and atomically install one work-volume bundle.

        Returns ``(generation, reply)``.  On a compare-and-set mismatch or a
        full work volume the candidate's files and descriptors are released
        here, so the failed publication returns its space before the reply.
        """
        with self._cond:
            gen_stale = expected != self.bundle_generation
            moved = mark is not None and mark != self._move_serial
            full = not gen_stale and not moved and \
                self._work_used + size > self._work_capacity
            if gen_stale or moved or full:
                for fd in work_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                _remove_tree(cand_dir)
                if gen_stale:
                    return None, {'error': 'stale_bundle'}
                if moved:
                    # A move rotated the volume while this attempt ran; the
                    # same accepted publication retries on the target.
                    return None, _RETRY
                return None, {'error': 'storage_full'}

            # Promote each revision's candidate file into the work directory.
            # The expected generation must still be the volume owner's
            # current code: a move that completed while this attempt ran
            # invalidates it, so every file lands on the same volume the
            # accounting refers to.
            target_dir = self.bundle_work
            records = {}
            fd_by_rev = {}
            installed_paths = []
            usable_fds = 0
            try:
                for record in entries:
                    if not record['usable']:
                        continue
                    rev = record['rev']
                    final_path = os.path.join(
                        target_dir, f'gen{expected + 1}-rev{rev}.bin')
                    src_path = os.path.join(cand_dir, f'pair-{rev}.bin')
                    os.rename(src_path, final_path)
                    installed_paths.append(final_path)
                    # Each work file holds just this revision's pair, so its
                    # bytes start at zero regardless of the child's cumulative
                    # bundle offset.
                    record['offset'] = 0
                    record['path'] = final_path
                    # The descriptors arrive in entry order, one per usable
                    # record, independent of how many unusable records sit
                    # between them.
                    fd_by_rev[rev] = work_fds[usable_fds]
                    usable_fds += 1
                    records[rev] = record
            except OSError:
                for path in installed_paths:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                for fd in work_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                _remove_tree(cand_dir)
                return None, {'error': 'bad_bundle'}

            # The child's descriptors stay open as the installed read ends.
            for rev, record in records.items():
                record['fd'] = fd_by_rev[rev]

            previous = self.bundle
            new_generation = self.bundle_generation + 1
            self.bundle = WorkBundleStore(target_dir, records)
            self.bundle_generation = new_generation
            # Replacing the generation unlinks the previous bundle's files in
            # previous.close() below, so its bytes must leave the accounting
            # before the new package's bytes are charged.
            if previous is not None:
                self._work_used -= sum(
                    2 * record['n'] for record in previous.records.values())
            self._work_used += size
            if candidate is not None:
                candidate['committed'] = True
        # The candidate directory is now empty; removing it frees no pair
        # bytes but keeps the work volume tidy.
        _remove_tree(cand_dir)
        if previous is not None:
            previous.close()
        return new_generation, {'generation': new_generation, 'ready': ready}

    # -- relocatable work volume ------------------------------------------

    def move_bundle_work(self, target):
        """Relocate the whole work volume to another local filesystem.

        The device keeps its established connection: the broker PID, the
        bundle generation, the trimmed range and the pair selection are all
        unchanged.  Committed files and the in-flight candidate's staged
        prefix are copied to ``target`` (which must already exist, be empty
        and live on a different filesystem), and only once everything is in
        place is the old volume emptied and released.  If the target cannot
        hold the calibration data, ``storage_full`` is returned and the old
        volume keeps serving.
        """
        if not self.relocatable:
            raise BundleError('bad_request')
        if not isinstance(target, str) or not os.path.isabs(target):
            raise BundleError('bad_request')
        try:
            mode = os.stat(target).st_mode
            same_device = os.stat(target).st_dev == os.stat(
                self.bundle_work).st_dev
            entries = os.listdir(target)
        except OSError:
            raise BundleError('bad_request')
        if not stat_module.S_ISDIR(mode) or same_device or entries:
            raise BundleError('bad_request')

        with self._cond:
            if self._moving:
                return {'error': 'work_busy'}
            self._moving = True
            self._move_serial += 1
            self._cond.notify_all()
        committed = False
        try:
            result = self._perform_move(target)
            committed = result.get('moved') is True
            return result
        finally:
            with self._cond:
                self._moving = False
                if committed:
                    self._move_serial += 1
                self._cond.notify_all()

    def _perform_move(self, target):
        """Build the new volume contents, then swap the old volume out.

        Runs with ``_moving`` set, so no new candidate can register and every
        running verifier is retired through the move serial.  Nothing on the
        old volume is touched until the target holds a complete copy; on any
        failure the partial copy is removed and the old volume keeps serving.
        """
        with self._cond:
            current = self.bundle_work
            store = self.bundle
            candidate = self._active_candidate
            used = self._work_used
            capacity = self._capacity(target)
            old_cand_dir = None
            cand_upper = 0
            sized = True
            if candidate is not None and not candidate['done']:
                # Ask the running attempt to retire.  The attempt thread owns
                # its own verifier, so it notices within one poll interval and
                # stops touching either volume; the move then restarts it on
                # the target.  Never close the descriptor from here.
                candidate['restart'] = True
                old_cand_dir = candidate['cand_dir']
                candidate['cand_dir'] = None
                cand_upper = candidate['upper']
                sized = cand_upper > 0
                self._cond.notify_all()
                # Wait for the attempt to park before any volume changes.
                while not candidate['done'] and candidate['phase'] != 'idle':
                    self._cond.wait(0.05)
                candidate['restart'] = False
            else:
                candidate = None
            # Every acquisition that still reads the old volume must finish
            # extracting its pair before the old files disappear.
            while self._volume_readers:
                self._cond.wait(0.05)
        if old_cand_dir is not None:
            _remove_tree(old_cand_dir)
        if not sized:
            # The attempt never reached the catalog, so its exact size is not
            # on record (the FIFO is paused inside the header or directory).
            # Reserve the whole CAL1 pair maximum; the restarted verifier
            # performs its own exact check against the target afterwards.
            cand_upper = MAX_BUNDLE_ENTRIES * 2 * MAX_AXIS_BYTES
        need = used + cand_upper
        if need > capacity:
            return {'error': 'storage_full'}

        copied = {}
        try:
            # Copy every committed revision file first; the installed store
            # keeps serving from the old volume until the swap.
            if store is not None:
                for rev, record in store.records.items():
                    dst = os.path.join(target, os.path.basename(record['path']))
                    _copy_file(record['path'], dst)
                    copied[rev] = dst
        except BaseException as error:
            for path in copied.values():
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if isinstance(error, StorageFull) or (
                    isinstance(error, OSError)
                    and error.errno in (errno.ENOSPC, errno.EDQUOT)):
                return {'error': 'storage_full'}
            return {'error': 'bad_request'}

        # Open every new-volume descriptor before touching the live records:
        # if the target cannot provide them, the old generation keeps serving
        # unchanged and the copies are released.
        new_fds = {}
        try:
            if store is not None:
                for rev in store.records:
                    new_fds[rev] = os.open(
                        copied[rev], os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            for fd in new_fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            for path in copied.values():
                try:
                    os.unlink(path)
                except OSError:
                    pass
            return {'error': 'storage_full'}

        with self._cond:
            # Swap the volume: the installed records now name target paths.
            if store is not None:
                for rev, record in store.records.items():
                    record['path'] = copied[rev]
                    fd = record.get('fd')
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    record['fd'] = new_fds.pop(rev)
                store.work_dir = target
            self.bundle_work = target
            self._work_capacity = capacity
            # The restarted candidate attempt reloads the new volume on its
            # own; no state needs hand-off here.
            self._cond.notify_all()
            # An acquisition that duplicated an old-volume descriptor before
            # the swap is still extracting its pair.  Wait for it, so the
            # reply carrying this success leaves only after every old-volume
            # reference (including unlinked-but-open data) has been released.
            while self._volume_readers:
                self._cond.wait(0.05)
        # Unlink the old files.  Their descriptors were closed above and the
        # installed records now reference the copies, so no broker or worker
        # process retains a reference to any old-volume entry.
        _empty_dir(current)
        return {'moved': True}

    def _run_unticketed(self, path, expected, outer_sha):
        parent_ctrl, child_ctrl = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        parent_ctrl.set_inheritable(False)
        child_ctrl.set_inheritable(False)
        try:
            pid = os.fork()
        except BaseException:
            parent_ctrl.close()
            child_ctrl.close()
            with self._cond:
                self._bundle_busy = False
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

            generation, _ready = self._commit_bundle(
                expected, sealed_fd, done['size'], by_rev, ready)
            sealed_fd = None
            if generation is None:
                return {'error': 'stale_bundle'}
            return {'generation': generation, 'ready': ready}
        finally:
            with self._cond:
                self._bundle_busy = False
                self._cond.notify_all()
            if sealed_fd is not None:
                os.close(sealed_fd)
            try:
                parent_ctrl.close()
            except OSError:
                pass

    def _run_ticketed(self, published):
        """Verify one accepted ticketed publication, replacing a lost worker.

        The publication keeps its original ``expected`` and its one slot; the
        producer keeps writing to the original FIFO descriptor.  A verifier
        that dies without a conclusion is replaced exactly once, resuming from
        the bytes the first attempt already staged.  A second loss discards
        the attempt, keeps the installed bundle and frees the slot.
        """
        ticket = published['ticket']
        attempt = 0
        while attempt < MAX_BUNDLE_ATTEMPTS:
            attempt += 1
            try:
                verifier = BundleVerifier(
                    published['path'], published['outer_sha'],
                    published['fd'], published['keeper']).start()
            except OSError:
                # No verifier could be created at all: treat it as a loss so
                # the single replacement still applies.
                if attempt < MAX_BUNDLE_ATTEMPTS:
                    continue
                self._finish_waiters(published, error='bundle_failed')
                return {'error': 'bundle_worker_lost', 'attempt': attempt}
            with self._cond:
                if self._bundle_pending is not published or self._closing:
                    verifier.close()
                    return {'error': 'bundle_failed', 'attempt': attempt}
                self._verifier = verifier
                published['attempt'] = attempt
                self._cond.notify_all()
            try:
                outcome = self._collect_verifier(verifier, published)
            finally:
                with self._cond:
                    if self._verifier is verifier:
                        self._verifier = None
                    self._cond.notify_all()
            if isinstance(outcome, VerifierLost):
                verifier.reap()
                if attempt < MAX_BUNDLE_ATTEMPTS:
                    # Same publication, same slot, same expected: the
                    # replacement starts where this attempt stopped.
                    continue
                self._finish_waiters(published, error='bundle_failed')
                return {'error': 'bundle_worker_lost', 'attempt': attempt}
            if outcome is _ABANDONED:
                # The publication was abandoned underneath us; stop the
                # child rather than let it hold the FIFO read end.
                verifier.close()
                return {'error': 'bundle_failed', 'attempt': attempt}
            error, done, entries, sealed_fd = outcome
            verifier.reap()
            if error is not None:
                # A conclusion, even a rejection, is final; it is never
                # retried.  The installed bundle is untouched.
                self._finish_waiters(published, error='bundle_failed')
                return {'error': error, 'attempt': attempt}
            by_rev = {}
            ready = 0
            for record in entries:
                if record['usable']:
                    by_rev[record['rev']] = record
                    ready += 1
            if ready != done['ready'] or not ready:
                os.close(sealed_fd)
                self._finish_waiters(published, error='bundle_failed')
                return {'error': 'bad_bundle', 'attempt': attempt}
            generation, _ready = self._commit_bundle(
                published['expected'], sealed_fd, done['size'], by_rev, ready)
            if generation is None:
                # The generation moved while this read was in flight; the
                # accepted publication can no longer satisfy its CAS.
                os.close(sealed_fd)
                self._finish_waiters(published, error='bundle_failed')
                return {'error': 'stale_bundle', 'attempt': attempt}
            self._finish_waiters(published, generation=generation,
                                 fd=self.bundle.fd, records=by_rev)
            return {'generation': generation, 'ready': ready,
                    'attempt': attempt}
        raise AssertionError('unreachable')

    def _collect_verifier(self, verifier, published):
        """Await one attempt's full conclusion.

        Returns ``(error, done, entries, sealed_fd)`` or a VerifierLost
        instance when the child exited before concluding.  A source stalled
        before EOF is not a loss: the wait simply continues.
        """
        entries = []
        sealed_fd = None
        while True:
            try:
                data = verifier.wait()
            except VerifierLost:
                return VerifierLost()
            if data is None:
                with self._cond:
                    if self._bundle_pending is not published or self._closing:
                        return _ABANDONED
                continue
            try:
                message = json.loads(data)
                if not isinstance(message, dict):
                    raise ValueError
            except (ValueError, json.JSONDecodeError):
                if sealed_fd is not None:
                    os.close(sealed_fd)
                return 'bad_bundle', None, None, None
            if 'error' in message:
                if sealed_fd is not None:
                    os.close(sealed_fd)
                error = message['error'] if isinstance(
                    message['error'], str) else 'bad_bundle'
                return error, None, None, None
            if 'entries' in message:
                if not isinstance(message['entries'], list):
                    return 'bad_bundle', None, None, None
                entries.extend(message['entries'])
                continue
            if message.get('done'):
                if not _is_int(message.get('size')) or \
                        not _is_int(message.get('ready')):
                    return 'bad_bundle', None, None, None
                received = verifier.take_fds()
                if len(received) != 1:
                    for extra in received:
                        os.close(extra)
                    return 'bad_bundle', None, None, None
                sealed_fd = received[0]
                return None, message, entries, sealed_fd
            return 'bad_bundle', None, None, None

    def _commit_bundle(self, expected, sealed_fd, size, by_rev, ready):
        with self._cond:
            # Re-check the generation under the lock: another publication
            # cannot run while busy, but keep the gate semantics explicit.
            if expected != self.bundle_generation:
                return None, ready
            previous = self.bundle
            new_generation = self.bundle_generation + 1
            self.bundle = MemfdBundleStore(sealed_fd, by_rev)
            self.bundle_generation = new_generation
        if previous is not None:
            previous.close()
        return new_generation, ready

    def _finish_waiters(self, published, generation=None, error=None,
                        fd=None, records=None):
        with self._cond:
            if self._bundle_pending is not published:
                return
            self._bundle_pending = None
            waiters = [entry for entries in self._pair_waiters.values()
                       for entry in entries if entry['ticket'] ==
                       published['ticket']]
            for entry in waiters:
                entry['done'] = True
                entry['generation'] = generation
                entry['error'] = error
                entry['records'] = records
                if fd is not None:
                    try:
                        # Each waiter owns an independent descriptor: a later
                        # commit may close the installed bundle's fd.
                        entry['fd'] = os.dup(fd)
                    except OSError:
                        entry['fd'] = None
                        entry['error'] = 'bundle_failed'
            for entry in waiters:
                entry['event'].set()
            self._cond.notify_all()

    def bundle_status(self, ticket):
        if not isinstance(ticket, str) or not TICKET_RE.match(ticket):
            raise BundleError('bad_request')
        with self._cond:
            published = self._bundle_pending
            if published is None or published['ticket'] != ticket:
                raise BundleError('bundle_not_pending')
            verifier = self._verifier
            pid = verifier.pid if verifier is not None else None
            return {'pid': pid, 'attempt': published['attempt']}

    def _select_pair(self, left, right, records):
        """Choose the greatest revision both windows and modes allow."""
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
        return max(candidates) if candidates else None

    def _deliver_pair(self, pair_fd, generation, record, deliver):
        """Copy one revision's pair out of an already-duplicated bundle fd."""
        rev = record['rev']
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
            remaining = pair_size
            src_off = offset
            dst_off = 0
            while remaining:
                try:
                    # Explicit, independently-advanced offsets make a
                    # multi-call transfer append rather than re-anchor.
                    moved = os.copy_file_range(
                        pair_fd, independent, remaining, src_off, dst_off
                    )
                except OSError as error:
                    # A work-volume regular file and a memfd live on
                    # different "filesystems", so cross-device copies fall
                    # back to sendfile.  sendfile has no explicit
                    # destination offset, so position the descriptor at the
                    # exact destination cursor before every call.
                    if error.errno != errno.EXDEV:
                        raise
                    os.lseek(independent, dst_off, os.SEEK_SET)
                    moved = os.sendfile(independent, pair_fd, src_off,
                                        remaining)
                if moved <= 0:
                    raise OSError('short pair copy')
                remaining -= moved
                src_off += moved
                dst_off += moved
            # The sendfile fallback advances the descriptor's own file
            # offset; the descriptor handed to the client via SCM_RIGHTS
            # shares that offset, so rewind to zero before sealing.
            os.lseek(independent, 0, os.SEEK_SET)
            fcntl.fcntl(independent, fcntl.F_ADD_SEALS, SEALS)
            sealed = os.dup(independent)
        finally:
            os.close(independent)
        raw = json.dumps(metadata).encode()
        try:
            deliver(raw, [sealed])
        finally:
            os.close(sealed)

    def acquire_pair_via(self, left_window, right_window, deliver):
        left = _validate_window(left_window)
        right = _validate_window(right_window)
        with self._cond:
            # Ordinary acquisition always reads the last committed bundle,
            # even while a new publication is verifying or being replaced.
            if self.bundle is None:
                raise BundleError('pair_unavailable')
            store = self.bundle
            records = store.records
            # A revision qualifies only when it lies inside both closed windows
            # and each side's verification mode is permitted: a direct axis
            # satisfies every device, while a repaired axis needs that side's
            # explicit allow_repair.  The greatest qualifying revision wins.
            rev = self._select_pair(left, right, records)
            if rev is None:
                raise BundleError('pair_unavailable')
            generation = self.bundle_generation
            record = records[rev]
            if isinstance(store, WorkBundleStore):
                # Each work-volume revision is a separate file; duplicate its
                # descriptor while the lock guarantees the store is current.
                # A concurrent move waits for this reader before unlinking the
                # old volume, so the copy always reads the original bytes.
                pair_fd = os.dup(record['fd'])
                self._volume_readers += 1
                on_volume = True
            else:
                # The memfd holds every pair; open an independent read end.
                pair_fd = os.open(
                    f'/proc/self/fd/{store.fd}', os.O_RDONLY | os.O_CLOEXEC)
                on_volume = False
        try:
            self._deliver_pair(pair_fd, generation, record, deliver)
        finally:
            os.close(pair_fd)
            if on_volume:
                with self._cond:
                    self._volume_readers -= 1
                    self._cond.notify_all()

    def acquire_pair_wait_via(self, left_window, right_window, ticket,
                              deliver, connection):
        """Wait for one tentatively-accepted publication, then tailor a pair.

        Only the publication registered at wait time matters: a replacement
        verifier does not cancel the wait, and a later publication cannot
        satisfy it.  On success the pair is chosen from that publication's
        committed package only, so an older installed bundle is never a
        fallback.
        """
        left = _validate_window(left_window)
        right = _validate_window(right_window)
        if not isinstance(ticket, str) or not TICKET_RE.match(ticket):
            raise BundleError('bad_request')
        entry = {'event': Event(), 'ticket': ticket, 'connection': connection,
                 'done': False, 'generation': None, 'error': None,
                 'fd': None, 'records': None}
        with self._cond:
            published = self._bundle_pending
            if published is None or published['ticket'] != ticket:
                raise BundleError('bundle_not_pending')
            self._pair_waiters.setdefault(connection, []).append(entry)
        try:
            deliver(json.dumps({'waiting': True}).encode())
            while not entry['event'].wait(0.2):
                with self._cond:
                    registered = entry in self._pair_waiters.get(
                        connection, ())
                if not registered:
                    # Disconnection cancels the registration.
                    return
            generation = entry['generation']
            error = entry['error']
            fd = entry['fd']
            records = entry['records']
            entry['fd'] = None
            try:
                if error is not None:
                    deliver(json.dumps({'error': error}).encode())
                    return
                # Choose only from the package this publication actually
                # committed; an older installed revision is never a
                # fallback.
                chosen = self._select_pair(left, right, records)
                if chosen is None:
                    deliver(json.dumps({'error': 'pair_unavailable'}).encode())
                    return
                self._deliver_pair(fd, generation, records[chosen], deliver)
            finally:
                if fd is not None:
                    os.close(fd)
        finally:
            with self._cond:
                entries = self._pair_waiters.get(connection)
                if entries and entry in entries:
                    entries.remove(entry)
                    if not entries:
                        self._pair_waiters.pop(connection, None)
                leftover = entry['fd']
                entry['fd'] = None
            if leftover is not None:
                try:
                    os.close(leftover)
                except OSError:
                    pass

    def trim_bundle(self, expected, min_rev, max_rev):
        """Online-remove still-deliverable revisions of the current bundle.

        Only the work-volume mode supports trimming and only the current
        generation is ever touched: a mismatched code is ``stale_bundle``.
        A trim that would remove the last deliverable revision is refused
        wholesale with ``would_empty_bundle``.  Repeating an already-trimmed
        range simply reports zero removals; the bundle code never changes.
        """
        if self.bundle_work is None:
            raise BundleError('bad_request')
        if not _is_int(expected) or not _is_int(min_rev) \
                or not _is_int(max_rev):
            raise BundleError('bad_request')
        if not (1 <= min_rev <= MAX_REVISION and 1 <= max_rev <= MAX_REVISION) \
                or min_rev > max_rev:
            raise BundleError('bad_request')
        with self._cond:
            if self._moving:
                # A move owns the volume layout while it copies and swaps;
                # the same trim can be repeated once the move replies.
                return {'error': 'work_busy'}
            store = self.bundle
            if store is None:
                raise BundleError('pair_unavailable')
            if expected != self.bundle_generation:
                raise BundleError('stale_bundle')
            if not isinstance(store, WorkBundleStore):
                # Defensive: without a work volume there is nothing to trim.
                raise BundleError('bad_request')
            records = store.records
            # Only revisions still present (i.e. still deliverable) inside the
            # closed range count; already-trimmed revisions are simply absent.
            doomed = sorted(
                rev for rev in records if min_rev <= rev <= max_rev)
            if not doomed:
                return {'generation': self.bundle_generation, 'removed': 0}
            if len(doomed) == len(records):
                raise BundleError('would_empty_bundle')
            reclaimed = 0
            for rev in doomed:
                record = records.pop(rev)
                fd = record.pop('fd', None)
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                path = record.pop('path', None)
                if path is not None:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                reclaimed += 2 * record['n']
            self._work_used = max(0, self._work_used - reclaimed)
            # The compare-and-set code is deliberately left untouched, so the
            # released capacity is available immediately for a new release.
            self._cond.notify_all()
            return {'generation': self.bundle_generation,
                    'removed': len(doomed)}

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
            # Dropping a pair-wait registration cancels the wait; the blocked
            # request thread notices its entry vanished and returns quietly.
            self._pair_waiters.pop(connection, None)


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
                        ticket=obj.get('ticket'),
                    )
                elif op == 'bundle_status':
                    result = self.server.broker.bundle_status(
                        obj.get('ticket'))
                elif op == 'trim_bundle':
                    result = self.server.broker.trim_bundle(
                        obj.get('expected'),
                        obj.get('min_rev'),
                        obj.get('max_rev'),
                    )
                elif op == 'move_bundle_work':
                    result = self.server.broker.move_bundle_work(
                        obj.get('target'))
                elif op == 'acquire_pair':
                    try:
                        if 'pending' in obj:
                            self.server.broker.acquire_pair_wait_via(
                                obj.get('left'),
                                obj.get('right'),
                                obj.get('pending'),
                                lambda payload, fds=(): finish(payload, fds),
                                connection,
                            )
                        else:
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
        wanted = int(op in ('acquire', 'acquire_pair') and 'error' not in result
                     and 'pending' not in fields and not result.get('waiting'))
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
    parser.add_argument(
        '--bundle-work', metavar='DIR', default=None,
        help='broker-exclusive local working directory that bounds the '
             'capacity of committed CAL1 bundles and verifying candidates')
    parser.add_argument(
        '--bundle-relocatable', action='store_true', default=False,
        help='allow move_bundle_work to relocate --bundle-work to another '
             'local filesystem while the broker keeps serving')
    parser.add_argument(
        '--bundle-work-capacity', metavar='BYTES', type=int, default=None,
        help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.bundle_work is not None and not os.path.isabs(args.bundle_work):
        parser.error('--bundle-work must be an absolute local directory')
    if args.bundle_relocatable and args.bundle_work is None:
        parser.error('--bundle-relocatable requires --bundle-work')
    broker = Broker(
        args.candidate, bundle_work=args.bundle_work,
        work_capacity=args.bundle_work_capacity,
        relocatable=args.bundle_relocatable)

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
