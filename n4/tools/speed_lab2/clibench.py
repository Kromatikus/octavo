#!/usr/bin/env python3
"""Paired back-to-back CLI bench. usage: clibench.py SIZE(256|1g) CYCLES TRIALS label=bin [label=bin ...]
First binary is the baseline. Per cycle, for each op, binaries run back-to-back (order rotates per
cycle), TRIALS runs each; median per (cycle, op, bin). Output removed before each run (not timed).
Wall time includes the CLI's fsync+publish (the real user path)."""
import sys, subprocess, time, os, statistics, json
J='/workspace/octavo_n4_speed2'; D=J+'/data'
size, cycles, trials = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
bins=[a.split('=',1) for a in sys.argv[4:]]
# label=ENV=v,ENV2=v@/path/bin sets env vars for that binary
envs={}
for i,(lab,b) in enumerate(bins):
    e=dict(os.environ)
    if '@' in b:
        pre,b=b.split('@',1)
        for kv in pre.split(','):
            k,v=kv.split('=',1); e[k]=v
    envs[lab]=e; bins[i]=[lab,b]
src={'256':D+'/p256','1g':D+'/p1g'}[size]
mib=os.path.getsize(src)/2**20
N='00112233445566778899aabbccddeeff'
base=bins[0][1]
# ciphertexts for open, made once by the baseline
ct={}
for f in ['sn4f','0x22']:
    ct[f]=f'{D}/bench_ct_{size}.{f}'
    if not os.path.exists(ct[f]):
        subprocess.run([base,'seal','-k',D+'/k','--test-file-nonce',N,'--format',f,'-o',ct[f],src],check=True,stderr=subprocess.DEVNULL)
ops=[('seal','sn4f'),('open','sn4f'),('seal','0x22'),('open','0x22')]
def run(b,op,f,lab=None):
    out=f'{D}/bench_out_{size}'
    if os.path.exists(out): os.remove(out)
    if op=='seal': cmd=[b,'seal','-k',D+'/k','--test-file-nonce',N,'--format',f,'-o',out,src]
    else: cmd=[b,'open','-k',D+'/k','-o',out,ct[f]]
    t=time.perf_counter(); subprocess.run(cmd,check=True,stderr=subprocess.DEVNULL,env=envs.get(lab)); dt=time.perf_counter()-t
    os.remove(out); return dt
res={}  # (op,f,label) -> list of per-cycle medians (MiB/s)
for c in range(cycles):
    order=bins[c%len(bins):]+bins[:c%len(bins)]
    for op,f in ops:
        for lab,b in order:
            ts=[run(b,op,f,lab) for _ in range(trials)]
            res.setdefault((op,f,lab),[]).append(mib/statistics.median(ts))
print(f'CLI {size} ({mib:.0f} MiB) cycles={cycles} trials={trials} (MiB/s, median per cycle)')
for op,f in ops:
    b0=res[(op,f,bins[0][0])]
    for lab,_ in bins:
        v=res[(op,f,lab)]
        pct=[100*(x/y-1) for x,y in zip(v,b0)]
        print(f'  {op:4} {f:4} {lab:14} '+' '.join(f'{x:7.1f}' for x in v)+(f'   vs base: {statistics.median(pct):+.1f}% [{min(pct):+.1f}..{max(pct):+.1f}]' if lab!=bins[0][0] else ''))
json.dump({'|'.join(k):v for k,v in res.items()},open(f'{J}/results/clibench_{size}_{int(time.time())}.json','w'))
