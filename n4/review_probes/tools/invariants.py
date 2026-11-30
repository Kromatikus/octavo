#!/usr/bin/env python3
"""attacks_n4_mix1 attack 2: nonlinear invariants under the N4 round.
(a) per keyed S-box: dim of {g: deg g <= d, g(S(x)) + g(x) = c} (method of attacks_n3_invariant1 Info-1, re-implemented);
(b) the new tie layer (and cross) cannot carry sum-of-byte quadratic forms (invariant1 Info-3 style)."""
import sys, itertools
KB = 16*(128+768+64)+128
D = open('/workspace/octavo_n4_review1/review_probes/data/keys_n4.bin','rb').read()
def boxes(k):
    o = k*KB; out = []
    for r in range(16):
        b = D[o+r*960:o+(r+1)*960]
        out += [(r,'S',b[128:384]), (r,'SM',b[384:640]), (r,'S2',b[640:896])]
    return out
def monos(d): return [m for k in range(1, d+1) for m in itertools.combinations(range(8), k)]
def mval(m, x):
    for i in m:
        if not (x >> i) & 1: return 0
    return 1
def rank(vecs):
    piv = {}; r = 0
    for v in vecs:
        while v:
            h = v.bit_length()-1
            if h in piv: v ^= piv[h]
            else: piv[h] = v; r += 1; break
    return r
def inv_dim(s, d):
    cols = []
    for m in monos(d):
        v = 0
        for x in range(256):
            if mval(m, s[x]) ^ mval(m, x): v |= 1 << x
        cols.append(v)
    cols.append((1 << 256) - 1)
    return len(cols) - rank(cols)
nk4 = int(sys.argv[1]) if len(sys.argv) > 1 else 64
nk5 = int(sys.argv[2]) if len(sys.argv) > 2 else 8
for d, nk in ((4, nk4), (5, nk5)):
    tot = weak = 0
    for k in range(nk):
        for (r, name, s) in boxes(k):
            dim = inv_dim(s, d); tot += 1; weak += dim > 0
    print(f"(a) degree <= {d}: {weak} of {tot} keyed N4 S-boxes ({nk} keys x 48) have a non-trivial invariant g(S(x)) = g(x) + c", flush=True)
def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        b >>= 1; hi = a & 0x80; a = (a << 1) & 0xFF
        if hi: a ^= 0xF5
    return p
inv = [0]*256
for a in range(1, 256):
    for b in range(1, 256):
        if gmul(a, b) == 1: inv[a] = b; break
print(f"(a) control: plain inversion over GF(2^8)/0x1F5, degree <= 4 invariant dim = {inv_dim(inv, 4)} (positive control, expected > 0)")
P = open('/workspace/octavo_n4_review1/review_probes/data/pub.bin','rb').read()
CH = [list(P[i*8:i*8+8]) for i in range(8)]
CR = [list(P[64+i*16:64+i*16+16]) for i in range(16)]
def lin_bits(M):
    n = len(M); rows = {}
    for i in range(n):
        for a in range(8):
            row = 0
            for j in range(n):
                for b in range(8):
                    if (gmul(M[i][j], 1 << b) >> a) & 1: row |= 1 << (8*j + b)
            rows[(i, a)] = row
    return rows
def quad_carry_dim(M):
    n = len(M); rows = lin_bits(M)
    unknowns = [(i, a, b) for i in range(n) for a, b in itertools.combinations(range(8), 2)]
    cols = []
    for (i, a, b) in unknowns:
        ra, rb = rows[(i, a)], rows[(i, b)]
        coef = {}
        pa = [p for p in range(8*n) if (ra >> p) & 1]; pb = [q for q in range(8*n) if (rb >> q) & 1]
        for p in pa:
            for q in pb:
                if p // 8 == q // 8: continue
                key = (min(p, q), max(p, q)); coef[key] = coef.get(key, 0) ^ 1
        v = 0
        for (p, q), c in coef.items():
            if c: v |= 1 << (p * 8 * n + q)
        cols.append(v)
    return len(unknowns), len(unknowns) - rank(cols)
for name, M in (('tie / chord staff (8x8 MDS, one face)', CH), ('cross (16x16 MDS, one beat)', CR)):
    nu, dim = quad_carry_dim(M)
    print(f"(b) {name}: sum-of-byte quadratic forms whose image has no cross-byte terms: dim {dim} of {nu} unknowns", flush=True)
I8 = [[1 if i == j else 0 for j in range(8)] for i in range(8)]
print(f"(b) control identity 8x8: dim {quad_carry_dim(I8)[1]} (expected 224)")
