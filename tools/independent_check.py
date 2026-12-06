#!/usr/bin/env python3
"""Independent (clean-room) re-implementation of the Velnorith lab hash (API v0.8.35/0.8.36), written only from reading the C source.
It does not load or run any C code of this repository. Pure Python 3, no dependencies: Argon2d (v1.3, t=1, p=1) + the VM + the final SHA-256.
Use:  python3 tools/independent_check.py        (all vectors of tests/test_vectors.cpp, about 1 minute)
      python3 tools/independent_check.py 8      (only the 8 MiB ones)"""
import hashlib, struct, sys, time
from multiprocessing import Pool

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M64


def rotl(x, n):
    n &= 63
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def P(v):
    # BLAKE2b round with the multiplication-hardened G of Argon2 (fBlaMka)
    for (ai, bi, ci, di) in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                             (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
        a, b, c, d = v[ai], v[bi], v[ci], v[di]
        a = (a + b + 2 * (a & M32) * (b & M32)) & M64
        d = rotr(d ^ a, 32)
        c = (c + d + 2 * (c & M32) * (d & M32)) & M64
        b = rotr(b ^ c, 24)
        a = (a + b + 2 * (a & M32) * (b & M32)) & M64
        d = rotr(d ^ a, 16)
        c = (c + d + 2 * (c & M32) * (d & M32)) & M64
        b = rotr(b ^ c, 63)
        v[ai], v[bi], v[ci], v[di] = a, b, c, d
    return v


COLS = [[2 * i + 16 * r + k for r in range(8) for k in (0, 1)] for i in range(8)]


def G(x, y):
    r = [a ^ b for a, b in zip(x, y)]
    z = r[:]
    for i in range(8):
        z[16 * i:16 * i + 16] = P(z[16 * i:16 * i + 16])
    for idx in COLS:
        vals = P([z[j] for j in idx])
        for j, val in zip(idx, vals):
            z[j] = val
    return [a ^ b for a, b in zip(z, r)]


def Hprime(T, data):
    if T <= 64:
        return hashlib.blake2b(struct.pack('<I', T) + data, digest_size=T).digest()
    r = -(-T // 32) - 2
    v = hashlib.blake2b(struct.pack('<I', T) + data, digest_size=64).digest()
    out = v[:32]
    for _ in range(2, r + 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        out += v[:32]
    v = hashlib.blake2b(v, digest_size=T - 32 * r).digest()
    return out + v


def argon2d_memory(pw, salt, m_blocks, outlen=32):
    """Argon2d, version 0x13, t=1, p=1. Returns (final memory as blocks, tag)."""
    h0 = hashlib.blake2b(
        struct.pack('<IIIIII', 1, outlen, m_blocks, 1, 0x13, 0)
        + struct.pack('<I', len(pw)) + pw + struct.pack('<I', len(salt)) + salt
        + struct.pack('<I', 0) + struct.pack('<I', 0), digest_size=64).digest()
    mem = [None] * m_blocks
    for n in (0, 1):
        mem[n] = list(struct.unpack('<128Q', Hprime(1024, h0 + struct.pack('<II', n, 0))))
    seg = m_blocks // 4
    for s in range(4):
        for i in range(2 if s == 0 else 0, seg):
            cur = s * seg + i
            prev = mem[cur - 1]
            j1 = prev[0] & M32
            ref_area = (i - 1) if s == 0 else (s * seg + i - 1)
            rel = (j1 * j1) >> 32
            rel = ref_area - 1 - ((ref_area * rel) >> 32)
            mem[cur] = G(prev, mem[rel % m_blocks])
    last = struct.pack('<128Q', *mem[m_blocks - 1])
    return mem, Hprime(outlen, last)


def load64(b, o=0):
    return struct.unpack_from('<Q', b, o)[0]


def b2s(x):
    return hashlib.blake2s(x, digest_size=32).digest()


def vm(memory_bytes):
    n = len(memory_bytes)
    seed = hashlib.sha256(b'VELNORITH-V0812-MEMORY-SEED' + struct.pack('<Q', n) + memory_bytes[:1024]
                          + memory_bytes[n // 2:n // 2 + 1024] + memory_bytes[n - 1024:]).digest()
    stream = b2s(seed + b'regs')
    r = [load64(seed, i * 8) for i in range(4)] + [load64(stream, i * 8) for i in range(4)]
    prog = []
    for i in range(0, 256, 2):
        st = b2s(seed + b'program' + struct.pack('<Q', i // 2))
        for j in range(2):
            p = st[j * 16:j * 16 + 16]
            prog.append((p[0] % 10, p[1] & 7, p[2] & 7, p[3], load64(p, 8)))
    chain = load64(seed) ^ rotl(load64(seed, 8), 17)
    mask = n - 8
    reads = 0
    for rnd in range(4):
        for pc in range(256):
            op, dst, src, aux, imm = prog[pc]
            d = r[dst]
            s = r[src]
            idx = ((d ^ s ^ imm ^ pc ^ rnd ^ chain) & mask) & ~7
            m = load64(memory_bytes, idx)
            reads += 1
            prev_d = d
            if op == 0: d = (d + s + imm) & M64
            elif op == 1: d = (d - (s ^ imm)) & M64
            elif op == 2: d = d ^ ((s + m) & M64)
            elif op == 3: d = (d * (s | 1)) & M64
            elif op == 4: d = d ^ (((d ^ imm) * (s | 1)) >> 64)
            elif op == 5: d = rotl(d ^ m, aux)
            elif op == 6: d = rotr((d + s) & M64, aux & 63)
            elif op == 7: d = m ^ rotl(s, aux)
            elif op == 8: d = rotl(((d ^ m) + (s ^ imm)) & M64, aux) ^ (((m | 1) * (s | 1)) >> 64)
            elif op == 9: d = rotl((d + m) & M64, s & 0xffffffff) ^ ((s * (imm | 1)) >> 64)
            r[dst] = d
            chain = (rotl(chain ^ rotl(m, 29) ^ prev_d ^ s ^ imm ^ (pc << 32) ^ rnd, aux + 17)
                     + 0x9e3779b97f4a7c15) & M64
            r[(dst + 1) & 7] ^= rotl((d + m + pc + chain) & M64, rnd + aux)
    payload = b'VELNORITH-V0812-VM' + b''.join(struct.pack('<Q', x) for x in r)
    cursor = r[0] ^ r[3] ^ r[7] ^ chain
    for i in range(64):
        cursor = rotl((cursor + r[i & 7] + i * 8) & M64, 17)
        payload += memory_bytes[(cursor & mask) & ~7:][:8]
    return hashlib.sha256(payload).digest()


def derive(tag, data):
    return hashlib.sha256(tag + struct.pack('<Q', len(data)) + data).digest()


def velnorith_hash(data, mem_mib):
    pw = derive(b'VELNORITH-V0835-INPUT', data)
    salt = derive(b'VELNORITH-V0835-SALT', data)[:16]
    mem, raw = argon2d_memory(pw, salt, mem_mib * 1024)
    mb = b''.join(struct.pack('<128Q', *blk) for blk in mem)
    v = vm(mb)
    return hashlib.sha256(b'VELNORITH-POW-EXPERIMENT-V0822' + raw + v).hexdigest()


def header(nonce):
    prev = bytes(range(32))
    merkle = bytes(range(32, 64))
    return struct.pack('<I', 0x20000000) + prev + merkle + struct.pack('<III', 0x671db480, 0x207fffff, nonce)


# golden values copied from tests/test_vectors.cpp
GOLD = {
    (8, 0): 'e2075deeb6cb94b6761fc4cf8edc4959aa47cdbdd1c9c94c4cf98792ccd4dc22',
    (8, 1): '720c53946a258484f02a8fbfd81f1af5c631c2aae303e5c8afd0cd49fd5c2740',
    (8, 0x10203040): 'd7295e70fd54ed0961d8de7f4232c6eed61419ec20fc1d7752607e1505f0d053',
    (8, 1234567): 'd9b4e42ec645bec91be11a1eb7484aa6dfe824a61fdaa56fb454975738314789',
    (16, 0): 'dba8b7b4e5390751d295d059650dcd9030571a1632c01faa774ae6659cf84033',
    (16, 1): '93fb3b1aa2a207b9782f8e06190ed0351e9b714c41cce9ffc6e7b48d6f769675',
    (16, 0x10203040): '97c68718d8f2bff9d253bed2842f9ed82a5cff5c5a6a84a52cc8b9ea52780fae',
    (16, 1234567): '71909982d56f853fcf5bd75adca3d62e6bf2bd455a8e321d8a4dd6d6c6e66f47',
    ('range80', 8): '0fa3f81bba8475da707c03c7065f5dbd97aeb7f25ed7bcd8c189b77f84869044',
    ('range80', 16): 'f837b807aceddbfce3dec0826de1032a74853d830000c45491ccb7bee8b5b7a6',
}


def job(key):
    t = time.time()
    if key[0] == 'range80':
        got = velnorith_hash(bytes(range(80)), key[1])
    else:
        got = velnorith_hash(header(key[1]), key[0])
    return key, got, time.time() - t


if __name__ == '__main__':
    keys = [k for k in GOLD] if len(sys.argv) < 2 else [k for k in GOLD if str(k[0]) in sys.argv[1:]]
    if len(sys.argv) > 1 and sys.argv[1] == 'one':
        keys = [(8, 0x10203040)]
    with Pool(min(len(keys), 6)) as pool:
        ok = 0
        for key, got, sec in pool.imap_unordered(job, keys):
            good = got == GOLD[key]
            ok += good
            print('%-22s %s  %5.0fs  mine=%s' % (key, 'MATCH' if good else 'DIFFERENT', sec, got), flush=True)
    print('%d/%d match the values written in the test file' % (ok, len(keys)))
