#!/usr/bin/env python3
"""Paired in-process bench: libbench.py CYCLES TRIALS label=n4speed2bin ...  (first = baseline).
t1 metrics run under `taskset -c 2`; t8 metrics unpinned (8 cores). Order rotates per cycle."""
import sys, subprocess, statistics
cycles, trials = int(sys.argv[1]), int(sys.argv[2])
bins=[a.split('=',1) for a in sys.argv[3:]]
res={}
for c in range(cycles):
    order=bins[c%len(bins):]+bins[:c%len(bins)]
    per={}
    for t in range(trials):
        for lab,b in order:
            for mode in ['t1','t8']:
                cmd=(['taskset','-c','2'] if mode=='t1' else [])+[b,mode]
                out=subprocess.run(cmd,check=True,capture_output=True,text=True).stdout
                for line in out.split('\n'):
                    if line.strip():
                        k,v=line.split(); per.setdefault((k,lab),[]).append(float(v))
    for k,v in per.items(): res.setdefault(k,[]).append(statistics.median(v))
metrics=sorted({k for k,_ in res}, key=lambda m:(m.endswith('t8'),m))
print(f'lib bench cycles={cycles} trials={trials} (MB/s, median per cycle)')
for m in metrics:
    b0=res[(m,bins[0][0])]
    for lab,_ in bins:
        v=res[(m,lab)]; pct=[100*(x/y-1) for x,y in zip(v,b0)]
        print(f'  {m:14} {lab:14} '+' '.join(f'{x:8.1f}' for x in v)+(f'   {statistics.median(pct):+.1f}% [{min(pct):+.1f}..{max(pct):+.1f}]' if lab!=bins[0][0] else ''))
