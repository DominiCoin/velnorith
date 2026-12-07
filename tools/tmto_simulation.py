#!/usr/bin/env python3
"""Time-memory trade-off (TMTO) simulation for the Velnorith lab hash. Pure Python 3, no dependencies.

Question: an attacker (GPU/ASIC) does not have to keep all the 8 or 16 MiB. If it keeps only a part of the blocks and recomputes the
missing ones when they are needed, how many more block computations (calls of the Argon2 compression G) does one hash cost?

Method (written only from reading the C source, nothing of the C code is run):
 1. one real hash is computed with tools/independent_check.py; for every block i we record the block it points to (ref[i]) and the
    blocks read by the final VM (indexes of its 1088 reads, plus the 3 blocks of its seed);
 2. block i needs block i-1 and block ref[i]. A kept block costs nothing. A missing block costs one G plus the blocks it needs
    (recursively, with a cache that lasts for the one request, which is generous for the attacker: the cache is counted as memory);
 3. strategies: keep every s-th block, and/or the last W blocks (the references point mostly to recent blocks).

Use:  python3 tools/tmto_simulation.py [8|16]        (default 8 MiB, about 2-4 minutes)
Result columns: kept memory (share of the full memory, including the temporary cache), time (G calls compared with a normal hash),
and memory x time, the figure that matters for a chip: below 1.00 the attacker gains by throwing memory away.
"""
import os
import struct
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import independent_check as ic  # noqa: E402

M32 = ic.M32
M64 = ic.M64


def real_graph(mem_mib, data):
    """Fill the memory like Argon2d (t=1, p=1) and record ref[i]; also the block indexes read by the VM."""
    pw = ic.derive(b'VELNORITH-V0835-INPUT', data)
    salt = ic.derive(b'VELNORITH-V0835-SALT', data)[:16]
    n = mem_mib * 1024
    import hashlib
    h0 = hashlib.blake2b(struct.pack('<IIIIII', 1, 32, n, 1, 0x13, 0) + struct.pack('<I', len(pw)) + pw
                         + struct.pack('<I', len(salt)) + salt + struct.pack('<I', 0) + struct.pack('<I', 0), digest_size=64).digest()
    mem = [None] * n
    ref = [None] * n
    for k in (0, 1):
        mem[k] = list(struct.unpack('<128Q', ic.Hprime(1024, h0 + struct.pack('<II', k, 0))))
    seg = n // 4
    for s in range(4):
        for i in range(2 if s == 0 else 0, seg):
            cur = s * seg + i
            prev = mem[cur - 1]
            j1 = prev[0] & M32
            area = (i - 1) if s == 0 else (s * seg + i - 1)
            rel = (j1 * j1) >> 32
            rel = area - 1 - ((area * rel) >> 32)
            ref[cur] = rel % n
            mem[cur] = ic.G(prev, mem[ref[cur]])
    mb = b''.join(struct.pack('<128Q', *b) for b in mem)
    reads = vm_read_blocks(mb)
    return n, ref, reads


def vm_read_blocks(mb):
    """The blocks (1 KiB) touched by the VM: the 3 blocks of the seed and every read. Same VM as independent_check.vm, with a log."""
    log = []
    real = ic.load64

    class Logged(bytes):
        def __getitem__(self, k):  # the seed and the 64 final reads are slices
            if isinstance(k, slice):
                log.append((k.start or 0) // 1024)
            return bytes.__getitem__(self, k)

    lb = Logged(mb)

    def spy(b, o=0):  # the 1024 reads of the program
        if b is lb:
            log.append(o // 1024)
        return real(b, o)

    ic.load64 = spy
    try:
        ic.vm(lb)
    finally:
        ic.load64 = real
    return sorted(set(log))


def closure(targets, kept, ref):
    """Number of blocks that have to be recomputed to get the targets (blocks 0, 1 and the kept ones are free)."""
    seen = set()
    stack = list(targets)
    while stack:
        j = stack.pop()
        if j < 2 or j in seen or kept(j):
            continue
        seen.add(j)
        stack.append(j - 1)
        stack.append(ref[j])
    return len(seen)


def evaluate(args):
    n, ref, reads, step, window, sample = args
    # forward pass: when block i is computed, block i-1 is in hand; a reference that is not kept is recomputed
    total = n
    peak = 0
    done = 0
    for i in range(2, n, sample):
        kept = (lambda j, i=i: j == i - 1 or j % step == 0 or j >= i - window)
        c = closure([ref[i]], kept, ref)
        total += c * sample
        peak = max(peak, c)
        done += 1
    # the VM at the end: the blocks it reads must exist (one cache for the whole VM)
    end = (lambda j: j % step == 0 or j >= n - window)
    c_end = closure(reads, end, ref)
    total += c_end
    peak = max(peak, c_end)
    stored = (n // step) + window
    mem = min(1.0, (stored + peak) / n)
    time = total / n
    return step, window, mem, time


if __name__ == '__main__':
    mib = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    print('computing one real hash of %d MiB to get its block dependencies...' % mib, flush=True)
    n, ref, reads = real_graph(mib, b'tmto-simulation')
    print('%d blocks; the VM touches %d different blocks' % (n, len(reads)), flush=True)
    sample = 4 if mib == 8 else 8
    jobs = []
    for window in (0, n // 16, n // 8):
        for step in (1, 2, 4, 8, 16, 32, 64):
            jobs.append((n, ref, reads, step, window, sample))
    print('simulating %d strategies (every %dth step sampled)...' % (len(jobs), sample), flush=True)
    with Pool(min(4, os.cpu_count() or 1)) as pool:
        results = pool.map(evaluate, jobs)
    print('\n kept every | + last W blocks | memory kept | time (x normal) | memory x time')
    for step, window, mem, time in results:
        print(' %10s | %15s | %10.0f%% | %15.2f | %13.2f' % ('all' if step == 1 else '1/%d' % step, window, 100 * mem, time, mem * time))
    best = min(results, key=lambda r: r[2] * r[3])
    print('\nbest memory x time: %.2f (keep %s, window %d, memory %.0f%%, time x%.2f)' % (
        best[2] * best[3], 'all' if best[0] == 1 else '1/%d' % best[0], best[1], 100 * best[2], best[3]))
