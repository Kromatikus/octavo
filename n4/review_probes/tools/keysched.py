#!/usr/bin/env python3
"""attacks_n4_mix1 attack 4: SN4C/ key schedule (counterpoint question), related-key / related-nonce, slide.
Uses repo/n3/python/octavo_n4.py (copy). Also writes data/relkeys.bin (pairs of related schedules, hull-lab format)."""
import sys, hashlib, itertools, random
sys.path.insert(0, '/workspace/attacks_n4_mix1/repo/n3/python')
import octavo_n4 as n4
import octavo_n3 as n3
R = random.Random(20261129)
def rb(n): return bytes(R.getrandbits(8) for _ in range(n))
def flat(g): return bytes(b for row in g for b in row)
def mat(sch):
    return [dict(rk=flat(r['rk']), S=bytes(r['S']), SM=bytes(r['SM']), S2=bytes(r['S2']), br=bytes(r['bridge'])) for r in sch.rounds], flat(sch.white)
def eqb(a, b): return sum(x == y for x, y in zip(a, b))
NK = int(sys.argv[1]) if len(sys.argv) > 1 else 100
print(f"# A. within-key collisions / alignment, {NK} random (seed, nonce)")
full_rk = face_eq = face_tot = 0; byte_eq = byte_tot = 0; sb_eq = 0; sb_pairs = 0; br_eq = 0; br_ent = br_ent_tot = 0
rot_face_eq = 0; rot_face_tot = 0; white_eq = 0; white_tot = 0; sbox_entry_eq = sbox_entry_tot = 0
for k in range(NK):
    rs, white = mat(n4.Schedule(rb(128), rb(16)))
    faces = [r['rk'][8*f:8*f+8] for r in rs for f in range(16)]
    seen = {}
    for x in faces: seen[x] = seen.get(x, 0) + 1
    face_eq += sum(c*(c-1)//2 for c in seen.values()); face_tot += len(faces)*(len(faces)-1)//2
    for a, b in itertools.combinations(range(16), 2):
        full_rk += rs[a]['rk'] == rs[b]['rk']
        byte_eq += eqb(rs[a]['rk'], rs[b]['rk']); byte_tot += 128
        br_eq += rs[a]['br'] == rs[b]['br']; br_ent += eqb(rs[a]['br'], rs[b]['br']); br_ent_tot += 64
    boxes = [r[t] for r in rs for t in ('S', 'SM', 'S2')]
    for a, b in itertools.combinations(range(len(boxes)), 2):
        sb_eq += boxes[a] == boxes[b]; sb_pairs += 1
        sbox_entry_eq += eqb(boxes[a], boxes[b]); sbox_entry_tot += 256
    for r in rs: white_eq += eqb(r['rk'], white); white_tot += 128
print(f"identical round keys rk_r == rk_s: {full_rk} of {NK*120} round pairs")
print(f"rk byte equality across round pairs (same position): {byte_eq}/{byte_tot} = {byte_eq/byte_tot:.5f} (random 1/256 = {1/256:.5f})")
print(f"equal 8-byte rk faces anywhere in a key (any round/face pair): {face_eq} of {face_tot} (random ~{face_tot/2**64:.2e})")
print(f"rk vs white byte equality: {white_eq}/{white_tot} = {white_eq/white_tot:.5f}")
print(f"identical S-box tables among the 48 per key: {sb_eq} of {sb_pairs}; table-entry equality {sbox_entry_eq/sbox_entry_tot:.5f} (random 1/256)")
print(f"identical bridge permutations across rounds: {br_eq} of {NK*120}; entry agreement {br_ent/br_ent_tot:.5f} (random 1/64 = {1/64:.5f})")

def cmp(sa, sb, shift=0):
    ra, wa = sa; rbb, wb = sb
    e = t = se = st = be = bt = 0
    for r in range(16 - shift):
        x, y = ra[r + shift], rbb[r]
        e += eqb(x['rk'], y['rk']); t += 128
        for q in ('S', 'SM', 'S2'): se += eqb(x[q], y[q]); st += 256
        be += eqb(x['br'], y['br']); bt += 64
    return e, t, se, st, be, bt
print("\n# B. related keys: flip one bit of seed or nonce (and N3 vs N4 for the same seed/nonce); slide = K' round r vs K round r+1")
tests = {'seed bit flip': [], 'nonce bit flip': [], 'slide (seed flip, shift 1)': [], 'slide (same key, shift 1)': [], 'N3 vs N4 same seed/nonce': []}
pairs_out = []
for k in range(NK // 2):
    seed, nonce = rb(128), rb(16)
    base = n4.Schedule(seed, nonce); mb = mat(base)
    i = R.randrange(1024); s2 = bytearray(seed); s2[i // 8] ^= 1 << (i % 8)
    rel = n4.Schedule(bytes(s2), nonce); mr = mat(rel)
    j = R.randrange(128); n2 = bytearray(nonce); n2[j // 8] ^= 1 << (j % 8)
    reln = n4.Schedule(seed, bytes(n2)); mn = mat(reln)
    tests['seed bit flip'].append(cmp(mb, mr)); tests['nonce bit flip'].append(cmp(mb, mn))
    tests['slide (seed flip, shift 1)'].append(cmp(mb, mr, 1)); tests['slide (same key, shift 1)'].append(cmp(mb, mb, 1))
    if k < 10: tests['N3 vs N4 same seed/nonce'].append(cmp(mb, mat(n3.Schedule(seed, nonce))))
    if k < 32: pairs_out += [base, rel, base, reln]
for name, v in tests.items():
    s = [sum(x[i] for x in v) for i in range(6)]
    print(f"{name}: rk byte eq {s[0]/s[1]:.5f}, S-box entry eq {s[2]/s[3]:.5f}, bridge entry eq {s[4]/s[5]:.5f}  (random 0.00391 / 0.00391 / 0.01562; {len(v)} key pairs)")
with open('/workspace/attacks_n4_mix1/data/relkeys.bin', 'wb') as out:
    for sch in pairs_out:
        for r in sch.rounds:
            out.write(flat(r['rk'])); out.write(bytes(r['S'])); out.write(bytes(r['SM'])); out.write(bytes(r['S2'])); out.write(bytes(r['bridge']))
        out.write(flat(sch.white))
print(f"wrote {len(pairs_out)} schedules (consecutive pairs: base/seed-flip, base/nonce-flip) to data/relkeys.bin")
