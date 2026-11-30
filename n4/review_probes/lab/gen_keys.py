#!/usr/bin/env python3
"""Dump N4 (tie) key material (from the repo's Python reference) for the Rust hull lab.
usage: gen_keys.py N out.bin pub.bin vec.txt
Per key: 16 rounds x [rk128 S256 SM256 S2 256 bridge64] + white128. Seeds are sha256-derived, deterministic.
"""
import sys, hashlib
sys.path.insert(0, '/workspace/octavo_n4_review1/python')
import octavo_n4 as n3
N = int(sys.argv[1])
out = open(sys.argv[2], 'wb')
vec = open(sys.argv[4], 'w')
for i in range(N):
    h = hashlib.sha256(b'hull1-seed-%d' % i).digest()
    seed = (h * 4)[:128]
    seed = b''.join(hashlib.sha256(b'hull1-seedx-%d-%d' % (i, j)).digest() for j in range(4))
    nonce = hashlib.sha256(b'hull1-nonce-%d' % i).digest()[:16]
    sch = n3.Schedule(seed, nonce)
    for r in sch.rounds:
        out.write(bytes(b for row in r['rk'] for b in row))
        out.write(bytes(r['S'])); out.write(bytes(r['SM'])); out.write(bytes(r['S2']))
        out.write(bytes(r['bridge']))
    out.write(bytes(b for row in sch.white for b in row))
    if i < 4:
        pt = hashlib.sha256(b'hull1-pt-%d' % i).digest() * 4
        c = n3.Cipher(seed, nonce)
        vec.write('%d %s %s\n' % (i, pt.hex(), c.encrypt_block(pt).hex()))
        # also 2-round reduced vector
        g = n3._as_grid(pt)
        for r in range(2):
            g = n3._round_enc(g, c.schedule.rounds[r], r)
        vec.write('R2 %d %s\n' % (i, n3._from_grid(g).hex()))
out.close()
pub = open(sys.argv[3], 'wb')
pub.write(bytes(b for row in n3.CHORD_M for b in row))
pub.write(bytes(b for row in n3.CROSS_M for b in row))
for M in n3.TRIPLET_MS:
    pub.write(bytes(b for row in M for b in row))
pub.close()
print('done', N)
