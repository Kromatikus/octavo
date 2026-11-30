#!/usr/bin/env python3
"""Run a command, print elapsed seconds and peak RSS (Linux ru_maxrss in KiB)."""
import os, sys, time, json

def main():
    if len(sys.argv) < 3:
        print("usage: time_run.py LABEL BYTECOUNT CMD...", file=sys.stderr)
        return 2
    label, bytes_ = sys.argv[1], int(sys.argv[2])
    cmd = sys.argv[3:]
    print(f"----- {label} -----")
    print("cmd:", " ".join(cmd), flush=True)
    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
        os._exit(127)
    _pid, status, rusage = os.wait4(pid, 0)
    elapsed = time.perf_counter() - t0
    if os.WIFEXITED(status):
        rc = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        rc = 128 + os.WTERMSIG(status)
    else:
        rc = 1
    rss_kb = int(rusage.ru_maxrss)  # Linux: KiB
    mb = bytes_ / (1024 * 1024)
    mbs = (mb / elapsed) if elapsed > 0 else 0.0
    rss_mib = rss_kb / 1024.0
    print(
        f"RESULT {label}: rc={rc} bytes={bytes_} elapsed_s={elapsed:.3f} "
        f"MB/s={mbs:.2f} peak_RSS_MiB={rss_mib:.1f} ru_maxrss_KiB={rss_kb}",
        flush=True,
    )
    return rc

if __name__ == "__main__":
    sys.exit(main())
