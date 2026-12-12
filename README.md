# Sealed calibration snapshot broker

A trusted local Unix sequence-packet broker stages a candidate source after
checking its size and expected SHA-256, then installs it as a sealed Linux
memfd. Existing clients can acquire independent read-only descriptors through
`SCM_RIGHTS`. A client holding an older descriptor can still read its
generation after the source is replaced. Generation updates are
compare-and-set. The broker bounds each snapshot at 64 KiB and expects
operators to use a private socket directory.

## Sources and worker processes

Each source path (a regular file or a FIFO) is served by a dedicated worker
process. The worker owns the read end of the source and performs the blocking
reads on behalf of publish requests, so a source that opens but never finishes
sending its bytes can stall a single publish without freezing the broker or
any other connection. The service process PID and socket stay alive for the
whole lifetime of the broker.

Forked workers close every inherited client and internal socket descriptor,
so a long-lived worker never interferes with the broker's live connections.

## Request protocol

All requests and replies are JSON packets on a `SOCK_SEQPACKET` Unix socket.
`acquire` and watch deliveries additionally carry one read-only memfd via
`SCM_RIGHTS`.

- `publish` — compare-and-set publication using the current source's size and
  the supplied SHA-256; replies `{"generation": n}` or an `error`.
- `acquire` — immediate reply with the current generation's metadata and an
  independent sealed read-only descriptor.
- `publish_bundle` — authenticate and install a CAL1 calibration bundle for
  dual-axis commissioning.  See [Calibration bundles](#calibration-bundles).
- `acquire_pair` — select and deliver one revision's left/right pair from the
  installed bundle.  See [Calibration bundles](#calibration-bundles).
- `trim_bundle` — `{"expected", "min_rev", "max_rev"}` online-removes
  still-deliverable revisions of the current bundle generation.  Only
  available when the broker runs with `--bundle-work`; see
  [Bundle work volume and online trimming](#bundle-work-volume-and-online-trimming).
- `move_bundle_work` — `{"target": <absolute local directory>}` relocates the
  whole bundle work volume to another local filesystem while the broker keeps
  serving.  Only available with `--bundle-relocatable`; see
  [Relocating the work volume](#relocating-the-work-volume).
- `source_status` — replies `{"epoch": e, "worker_pid": pid}`. The first
  source starts at epoch 1.
- `switch_source` — `{"candidate": <absolute local path>, "sha256": ...}`.
  The candidate is opened and read in an isolated trial process without
  disturbing the serving source; trial bytes never publish. On success the
  epoch increments, a new worker takes over, and the reply is
  `{"epoch": e, "worker_pid": pid}`. Failures (bad size/digest, missing or
  non-regular/non-FIFO path, relative path) return an `error` and leave the
  epoch and worker unchanged. Only one switch runs at a time; an overlapping
  request gets `{"error": "switch_busy"}`.
- `watch` — `{"after": n}`, where `n` must equal the generation registered at
  that moment. It first replies `{"watching": true}`, then, when the first
  generation greater than `n` commits, pushes exactly one acquire-shaped
  packet with a fresh independent read-only descriptor. Pre-registration
  generations, trial bytes and cancelled publishes never trigger a delivery.
  Disconnecting cancels a watch; the client sends no further requests while
  watching.

## Calibration bundles

`publish_bundle` and `acquire_pair` serve dual-axis commissioning alongside the
original single-snapshot protocol; the two subsystems keep independent
compare-and-set generations and never interfere with each other.

### Bundle format and `publish_bundle`

`publish_bundle` takes a trusted local absolute `path` (a regular file or
FIFO), an `expected` bundle generation (starting at 0) and the lowercase
hexadecimal `sha256` of the directory bytes. A bundle is:

1. the four-byte magic `CAL1`;
2. a four-byte little-endian unsigned directory length;
3. that many bytes of UTF-8 JSON directory, at most 256 KiB, holding 1–1024
   entries `[rev, n, [lenL, lenR, lenP], [shaL, shaR, shaP]]` with distinct
   revisions 1–65535 and an axis byte count `n` of 1–32768;
4. in entry order, three zlib frames (left, right, XOR parity) whose encoded
   lengths are 1–33024 and whose decoded bytes match the catalogued digests.

Every frame must be exactly one complete zlib stream with no trailing data,
the declared decoded length and digest, or that frame alone is unusable.
A revision is deliverable when both axes verify directly, or when exactly one
axis is unusable and the parity frame plus the other verified axis reproduce
it, confirmed against the missing axis's catalogued digest. Any outer boundary
error (bad magic, bad directory, missing or trailing bytes) is `bad_bundle`; a
bundle with no deliverable revision is `no_usable_revision`. A wrong
`expected` generation is `stale_bundle` and at most one bundle read runs at a
time, so an overlapping request with the right generation gets `bundle_busy`.
Any failure leaves the installed bundle untouched. On success the reply is
`{"generation": n, "ready": k}` with `k` the number of deliverable revisions.

#### Resumable FIFO publications (`ticket`)

A FIFO publication may carry an optional `ticket` of 1–48 ASCII letters,
digits, hyphens or underscores. A ticket is refused (`bad_request`) for a
regular-file or any other non-FIFO source, and for a malformed value. The
ticket binds one publication to one verifier process, so an operator can ask
`bundle_status` which process is currently responsible for it:

- `bundle_status` — `{"ticket": ...}` replies `{"pid": p, "attempt": n}` with
  the current verifier PID and its verify ordinal, or `{"pid": null, ...}`
  between attempts or once the conclusion has been reached. A ticket with no
  outstanding publication is `bundle_not_pending`; a malformed ticket is
  `bad_request`.

If the verifier process exits unexpectedly before reaching a complete
conclusion, the broker takes over the same publication exactly once. The
publication keeps its original `expected`, occupies its original slot and is
still fed through the original single-shot FIFO write end — the producer does
not reopen or resend anything. The replacement resumes from the bytes the
first attempt had already staged in a broker-held memfd, so no byte of the
one-shot source is consumed twice and none written during the handover is
lost. The complete package only becomes effective once every write end has
closed and a real EOF has been read.

A complete verification that rejected the bundle (for example `bad_bundle`)
is reused as-is and is never retried. A second unexpected exit before a
conclusion reports `bundle_worker_lost`, keeps the previously installed bundle
and frees the slot. An accepted publication replies exactly once on its
original connection with its usual success or error fields plus `attempt`,
the ordinal (1 or 2) of the verification attempt that actually finished.

### `acquire_pair`

Each side supplies `[min_rev, max_rev, allow_repair]` (closed bounds, boolean
last). The broker chooses the greatest revision inside both windows whose
verification modes each side permits — a `direct` axis always qualifies while
a `repaired` axis requires that side's `allow_repair`. No match is
`pair_unavailable`; malformed windows are `bad_request`. The reply carries
`generation, revision, left_size, size, sha256, left_mode, right_mode` (modes
`direct`/`repaired`) and one independent sealed read-only FD whose bytes are
left then right, with `sha256` over the concatenation. Descriptors already
handed out keep returning their original bytes after later commits.

### Debug devices and `pending`

`acquire_pair` may combine its normal `left` and `right` windows with
`pending`, the ticket of an outstanding publication. The broker first replies
`{"waiting": true}`; the device then sends nothing more until the final
result arrives, and disconnecting cancels the registration. The wait is bound
to the publication registered at that moment: a verifier replacement does not
cancel it and a later publication cannot satisfy it. On success the pair is
selected by the requesting device's own two windows and `allow_repair` flags
from the package that publication actually committed, and the reply is the
usual pair metadata plus an independent sealed FD. If that package has no
matching revision the result is `pair_unavailable` even when the previously
installed bundle would have matched. A failed publication reports
`bundle_failed`, an unknown ticket `bundle_not_pending` and malformed
arguments `bad_request`.

Ordinary `acquire_pair` and `acquire` never wait: during a verification or a
verifier replacement they keep returning the last committed content, with the
original compare-and-set, `bundle_busy` and unticketed semantics unchanged.

### Bundle work volume and online trimming

The optional `--bundle-work DIR` startup argument names a broker-exclusive
local working directory used only for that run.  With it enabled, the
calibration data of every committed bundle and of a candidate being verified
— including its temporary staging — lives as regular files under that
directory and is bounded by the volume's real capacity.  Independent
descriptors already delivered to devices do not count against the quota, and
reading committed data never re-opens the original source.

In this mode a regular file or a resendable FIFO is verified in an isolated
child that writes one file per deliverable revision onto the work volume.
With `--bundle-relocatable` that child is additionally resumable: it stages
the raw source prefix in a broker-owned memfd so an online move can restart
it on the new volume.  Either way, when the volume cannot hold a candidate —
whether an actual write returns `ENOSPC` mid-verification or the remaining
capacity is insufficient at commit — `publish_bundle` answers
`{"error": "storage_full"}` and the candidate's files and descriptors are
released before the reply, so its whole working set is available again.  The
old package, any already-trimmed range and the bundle compare-and-set code
are untouched, so the same `expected` value retries
unchanged.  CAL1 framing, size limits, verification, parity repair and the
real-EOF commit condition are identical to the default mode.  A request
carrying a `ticket` is refused with `bad_request`: the resumable one-shot
ticket machinery belongs to the default mode only.

`trim_bundle` takes `expected`, `min_rev`, `max_rev`.  `expected` is a
non-negative integer and the closed range lies within 1–65535; any illegal
argument, or the operation itself when no work directory is configured, is
`bad_request`.  With no bundle installed the result is `pair_unavailable`, and
a code that does not match the current generation is `stale_bundle`.  Only
revisions of the current generation that are still deliverable and fall inside
the range are removed; a call that would remove the last deliverable revision
is refused wholesale with `would_empty_bundle`.  On success the reply is
`{"generation": n, "removed": k}`, where `k` is the number removed this time
(repeating an already-trimmed range yields zero) and the bundle code never
changes.

From the moment a successful trim replies, the reclaimed capacity is usable by
a new release.  New `acquire_pair` calls choose from the remaining revisions
with the device's original dual-axis windows and repair permissions; an
acquisition overlapping a trim may observe either the pre- or post-trim set but
always receives a complete result.  Descriptors handed out earlier keep
returning their original bytes even after their revision was trimmed or the
generation was replaced.  The next bundle's eligibility is decided solely by
its own verification, so a revision number may reappear in a later generation.

### Relocating the work volume

The optional `--bundle-relocatable` startup argument, which requires
`--bundle-work` and is refused on its own, lets an operator swap the working
volume of a live broker without dropping a single connection.  A calibration
station's maintenance window can then retire the volume currently in use
(e.g. the CAL1 roll) while production keeps writing to the original FIFO.

`move_bundle_work` takes one `target`: an already-existing, empty absolute
directory on a *different* local filesystem that is reserved for this broker.
The target may be reused for a retry after a failed attempt.  The request is
refused with `bad_request` when the mode is not enabled, the path is not an
absolute existing directory, or the target is on the current volume; a second
concurrent move (or a trim during one) gets `work_busy`.

The move copies the committed pair files and then swaps the volume in one
step.  The bundle code, the already-trimmed range and the availability of the
current generations are untouched, and the broker PID, its established
connections and the `acquire_pair` selection rules all survive.  A candidate
that a `publish_bundle` is still verifying is preserved too: its raw staged
prefix lives in a broker-owned memfd, so the in-flight verifier is restarted
on the target and the one-shot FIFO producer continues on its original write
end without resending a byte.  The original publication connection still
receives exactly one final result, even if the FIFO had stopped mid-frame
when the move was requested.  If the verifier had not yet reached the
catalogue, the move reserves the full CAL1 pair maximum for it and the
restarted verifier performs the exact check.

On success the reply is `{"moved": true}`.  By the time it is sent the old
working directory has been emptied and every broker and worker reference to
it released, including descriptors on files that were unlinked while still
open; the old volume may then be taken offline and publication, acquisition
and trimming continue on the target.  Descriptors already delivered to
devices are independent sealed memfds and always keep returning their
original bytes.

If the target volume cannot hold the calibration data — the committed
generation plus the in-flight candidate's upper bound — the reply is
`{"error": "storage_full"}`, any partial copy is removed before the reply, and
the old volume keeps serving; the same target can be retried once space is
free.  A target with at least 256 MiB free can always accept a committed CAL1
bundle at its maximum size plus a maximum-size candidate.  New
`publish_bundle` and `trim_bundle` requests may answer `work_busy` during a
move, or run normally under their original contracts.

### Isolation and the 64 MiB budget

Each bundle is read and authenticated in a short-lived forked child, so a FIFO
paused before its final EOF blocks only that child; `acquire`, `acquire_pair`,
`source_status` and the switch protocol keep answering promptly. Verified pair
bytes are written straight into a sealed kernel memfd and pair descriptors are
produced with kernel-side `copy_file_range`, so neither the bundle bytes nor a
delivered pair ever enter the broker's user-space address space. In work-volume
mode the same kernel-side transfer (with a `sendfile` fallback across the
regular-file/memfd boundary) fills the delivered memfd, while the persistent
copy stays on the work volume. Ticketed verifiers stage the raw source with
`splice` into a broker-held memfd for the same reason; that memfd, not the
broker heap, holds the resumable prefix.

glibc otherwise reserves a large virtual malloc arena (and Python an 8 MiB
stack) per thread, which would exhaust the 64 MiB virtual-address budget
before any real memory is touched. The broker therefore calls
`mallopt(M_ARENA_MAX, 1)` and sets a bounded thread stack at startup, keeping
the service process near its ~20 MiB resident footprint even with 1024
revisions and four concurrent connections.

## Online switching semantics

When a switch succeeds, every publish still unfinished on the old source
receives `{"error": "source_retired"}` once on its original connection, the
old worker is closed and reaped, and even if the rest of the old bytes later
arrive they cannot commit. A rejected switch leaves such a publish free to
complete normally. Already committed generations and descriptors handed out
earlier remain valid, and generation numbers keep increasing with the same
compare-and-set meaning across epochs.

While a trial read is in progress, `acquire`, `source_status` and other
switch requests on separate connections keep answering promptly; the
switch-success reply, the `source_retired` reply and the old worker exit all
land within the operational time budget after the candidate reaches EOF.

## Concurrency model

A `SOCK_SEQPACKET` connection is driven by one thread per direction: the
handler thread only reads requests and the sender thread only writes replies,
while the actual work runs on per-request worker threads that communicate over
an internal socket pair. Client code should likewise avoid issuing concurrent
blocking calls on a single connection from multiple threads; give each
long-lived or blocking operation its own connection.

Python 3.11 on Linux with `memfd_create`, `SOCK_SEQPACKET` and `SCM_RIGHTS`.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```
