# Sealed calibration snapshot broker

A trusted local Unix sequence-packet broker stages a candidate file after checking its size and expected SHA-256, then installs it as a sealed Linux memfd. Existing clients can acquire independent read-only descriptors through `SCM_RIGHTS`. A client holding an older descriptor can still read its generation after replacement or removal of the candidate file. Generation updates are compare-and-set. An invalid candidate leaves the current generation usable. The broker keeps the active state in memory, bounds each snapshot at 64 KiB and expects operators to use a private socket directory.

Python 3.11 on Linux with `memfd_create`, `/proc` and Unix descriptor transfer. The synthetic demo proves that one connection can read both generations, with `first` on the old descriptor and `second` on the new one.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```
