"""Benchmark a fresh process on generated documentation-address SSH entries (no network)."""
import argparse
from datetime import datetime,timedelta,timezone
from pathlib import Path
import sys
import tempfile
import time

from external_stream import stream


def peak_bytes():
    if sys.platform=="win32":
        import ctypes as c
        from ctypes import wintypes as w
        class Counters(c.Structure):
            _fields_=[("cb",w.DWORD),("faults",w.DWORD)]+[(n,c.c_size_t) for n in
                       ("peak_ws","ws","peak_paged","paged","peak_nonpaged","nonpaged","pagefile","peak_pagefile")]
        v=Counters();v.cb=c.sizeof(v)
        k=c.WinDLL("kernel32",use_last_error=True);ps=c.WinDLL("psapi",use_last_error=True)
        k.GetCurrentProcess.restype=w.HANDLE
        ps.GetProcessMemoryInfo.argtypes=[w.HANDLE,c.POINTER(Counters),w.DWORD]
        if not ps.GetProcessMemoryInfo(k.GetCurrentProcess(),c.byref(v),v.cb):raise c.WinError(c.get_last_error())
        return v.peak_ws
    import resource
    value=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform=="darwin" else value*1024


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("rows",type=int)
    n=p.parse_args().rows
    if not 1<=n<=1_000_000: p.error("choose 1..1000000 rows")
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);inp=root/"simulated.txt";out=root/"report.json"
        base=datetime(2026,1,1,tzinfo=timezone.utc)
        with inp.open("w",encoding="utf8",newline="\n") as f:
            for i in range(n):
                # Interleave 29 groups, reverse short time blocks, and reset each group.
                t=base+timedelta(seconds=(i//32)*32+31-i%32)
                outcome="Accepted" if (i//29)%11==10 else "Failed"
                f.write(f"{t.isoformat()} demo sshd[3]: {outcome} password for u{i%29} from 192.0.2.7 port 2048 ssh2\n")
        start=time.perf_counter()
        with inp.open(encoding="utf8") as src,out.open("w",encoding="utf8",newline="\n") as dst:
            counts,db=stream(src,dst,scratch=root)
        print(f"rows={n} alerts={counts['alerts']} input_bytes={inp.stat().st_size} "
              f"peak_process_bytes={peak_bytes()} primary_spool_bytes={db} "
              f"output_bytes={out.stat().st_size} seconds={time.perf_counter()-start:.2f}")
if __name__=="__main__":main()
