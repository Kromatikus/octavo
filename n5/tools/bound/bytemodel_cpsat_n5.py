"""N5 byte-model minimum active S-boxes (OR-tools CP-SAT).

Copied from the N4 boundcheck script (/workspace/octavo_n4_boundcheck1/work/bytemodel_cpsat.py,
sha256 28b9b26c...) and changed only where N5 differs from N4:
  * no bow layer (N5 removes the bow ARX step), so the relaxed-bow constraints are gone;
  * bridges come from the N5 key schedule (python/octavo_n5.py, format 0x25).
Everything else is the same sound truncated-differential relaxation: MDS branch-number rules on
chord (BN9, staff then face), shell bridges (mix2, BN3), triplets (BN4), folded cross (BN17) and
tie (BN9). Active S-boxes are counted in the three S-box layers per round (S, SM, S2).
A trail's probability is at most 2^(-6 * active), since SM4's max DP and LP are both 2^-6.
Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium."""
import sys, json, time, hashlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
import octavo_n5 as n5
from ortools.sat.python import cp_model
TRIP = n5.TRIPLET_WINDOWS

def build(R, bridges, tie=True):
    m = cp_model.CpModel()
    def v(): return m.NewBoolVar("")
    def branch(ins, outs, bn):
        z = v()
        for x in ins: m.AddImplication(x, z)
        for y in outs: m.AddImplication(y, z)
        m.AddBoolOr(ins).OnlyEnforceIf(z)
        m.AddBoolOr(outs).OnlyEnforceIf(z)
        m.Add(sum(ins) + sum(outs) >= bn).OnlyEnforceIf(z)
    st = [v() for _ in range(128)]
    m.AddBoolOr(st)
    A, Mm, C = [], [], []
    def layer(idx_groups, bn):
        for idx in idx_groups:
            outs = [v() for _ in idx]
            branch([st[q] for q in idx], outs, bn)
            for q, o in zip(idx, outs): st[q] = o
    for r in range(R):
        A.append(list(st))
        for lo in (0, 8):
            layer([[8*f+t for t in range(8)] for f in range(lo, lo+8)], 9)
            layer([[8*f+t for f in range(lo, lo+8)] for t in range(8)], 9)
        for c in range(64):
            idx = [c, 64 + bridges[r][c]]
            layer([idx], 3)
        for f in range(16):
            for (i, j, k) in TRIP:
                layer([[8*f+i, 8*f+j, 8*f+k]], 4)
        Mm.append(list(st))
        layer([[8*f+t for f in range(16)] for t in range(8)], 17)
        C.append(list(st))
        if tie:
            layer([[8*f+t for t in range(8)] for f in range(16)], 9)
    lits = []
    for r in range(R): lits += A[r] + Mm[r] + C[r]
    m.Minimize(sum(lits))
    return m, A, Mm, C

if __name__ == "__main__":
    R = int(sys.argv[1]); k = int(sys.argv[2]); tl = float(sys.argv[3]) if len(sys.argv) > 3 else 300
    tie = (sys.argv[4] != "notie") if len(sys.argv) > 4 else True
    workers = int(sys.argv[5]) if len(sys.argv) > 5 else 4
    # optional 6th arg "s1": search hint, restrict to trails with exactly one active byte at the
    # input of round 1. A solution is still a valid trail (an upper bound on the minimum); it does
    # not change what "min_active" means, and best_bound is then only valid for that sub-space.
    s1 = len(sys.argv) > 6 and sys.argv[6] == "s1"
    seed = hashlib.sha256(b"boundcheck%d" % k).digest()*4
    nonce = hashlib.sha256(b"nonce%d" % k).digest()[:16]
    sc = n5.Schedule(seed, nonce)
    br = [sc.rounds[r]["bridge"] for r in range(R)]
    m, A, Mm, C = build(R, br, tie)
    if s1:
        m.Add(sum(A[0]) == 1)
    s = cp_model.CpSolver(); s.parameters.max_time_in_seconds = tl; s.parameters.num_workers = workers
    t0 = time.time(); st = s.Solve(m)
    lay = lambda L: [sum(s.Value(x) for x in L[r]) for r in range(R)]
    print(json.dumps(dict(cipher="N5", R=R, key=k, hint_s1=s1, tie=tie, status=s.StatusName(st), min_active=int(s.ObjectiveValue()), best_bound=s.BestObjectiveBound(),
        bits6=6*int(s.ObjectiveValue()), S=lay(A), SM=lay(Mm), S2=lay(C), secs=round(time.time()-t0,1))), flush=True)
