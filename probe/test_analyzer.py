#!/usr/bin/python3 -I
"""Offline tests for amdgpu-probe.py parser + analyzer, synthetic data only.

    python3 -I probe/test_analyzer.py [WORKDIR]     (default: scratch/test-analyzer)

Touches nothing outside WORKDIR. No root, no tracefs/debugfs/kmsg access.
"""
import importlib.util
import json
import os
import shutil
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("probe", os.path.join(HERE, "amdgpu-probe.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

PFX = "amdgpu 0000:03:00.0: amdgpu: "

# Pages (4 KiB GPU pages). Hyprland (tgid 1000) VM:
#   A: 0x800100000-0x80010ffff  mapped, then unmapped at 100.2 -> fault page A+5 = UNMAPPED
#   B: 0x800200000-0x8002000ff  mapped, still mapped           -> fault page B+1 = MAPPED
#   C: 0x800300000-0x8003000ff  mapped only AFTER the fault     -> fault page C+1 = NEVER (late event ignored)
#   page 0x800400010 near nothing in particular                -> NEVER, nearest = closest mapping
# hyprlock (tgid 2000) faults at B+1, which is mapped only in Hyprland's VM -> must be NEVER for hyprlock.
# niri (tgid 3000) faults with no trace events at all -> "no map/unmap events" message.
A, B, C, D = 0x800100000, 0x800200000, 0x800300000, 0x800400010
FAULT_TS = 101.0


def fault_lines(ts, proc, pid, thread, tid, page, status=True):
    va = page << 12
    out = [
        (ts, PFX + "[gfxhub] page fault (src_id:0 ring:24 vmid:6 pasid:32770)"),
        (ts, PFX + " Process %s pid %d thread %s pid %d" % (proc, pid, thread, tid)),
        (ts, PFX + "  in page starting at address 0x%016x from client 0x1b (UTCL2)" % va),
    ]
    if status:
        out += [
            (ts, PFX + "GCVM_L2_PROTECTION_FAULT_STATUS:0x00601031"),
            (ts, PFX + "\t Faulty UTCL2 client ID: TCP (0x8)"),
            (ts, PFX + "\t MORE_FAULTS: 0x1"),
            (ts, PFX + "\t WALKER_ERROR: 0x0"),
            (ts, PFX + "\t PERMISSION_FAULTS: 0x3"),
            (ts, PFX + "\t MAPPING_ERROR: 0x0"),
            (ts, PFX + "\t RW: 0x0"),
        ]
    return out


def kernel_log():
    L = []
    L += fault_lines(FAULT_TS, "Hyprland", 1000, "Hyprland:cs0", 1007, A + 5)
    L += fault_lines(FAULT_TS + 0.001, "Hyprland", 1000, "Hyprland:cs0", 1007, B + 1, status=False)
    L += fault_lines(FAULT_TS + 0.002, "Hyprland", 1000, "Hyprland:cs0", 1007, C + 1, status=False)
    L += fault_lines(FAULT_TS + 0.003, "Hyprland", 1000, "Hyprland:cs0", 1007, D, status=False)
    L += fault_lines(FAULT_TS + 0.004, "hyprlock", 2000, "hyprlock:cs0", 2003, B + 1, status=False)
    L += fault_lines(FAULT_TS + 0.005, "niri", 3000, "niri:cs0", 3001, 0x900000000, status=False)
    L += [
        (111.0, PFX + "ring gfx_0.1.0 timeout, signaled seq=4711, emitted seq=4713"),
        (111.0, PFX + "Process information: process Hyprland pid 1000 thread Hyprland:cs0 pid 1007"),
        (111.1, PFX + "Starting gfx_0.1.0 ring reset"),
        (111.2, PFX + "Ring gfx_0.1.0 reset succeeded"),
    ]
    return L


def trace_line(comm, tid, tgid, ts, ev, args):
    tg = "%7s" % tgid if tgid is not None else "-------"
    return "%16s-%-7d (%s) [003] ..... %12.6f: %s: %s\n" % (comm, tid, tg, ts, ev, args)


def mapev(ev, start, last, bo="00000000deadbeef"):
    return "bo=%s, start=%x, last=%x, offset=0000000000, flags=e" % (bo, start, last)


def ftrace():
    T = [
        "# tracer: nop\n",
        trace_line("Hyprland", 1000, 1000, 99.0, "amdgpu_vm_bo_map", mapev("m", A, A + 0xffff, "00000000aaaa0001")),
        trace_line("Hyprland:cs0", 1007, 1000, 99.5, "amdgpu_vm_bo_mapping",
                   "soffs=%010x, eoffs=%010x, flags=e" % (A, A + 0xffff)),
        trace_line("Hyprland", 1000, 1000, 100.2, "amdgpu_vm_bo_unmap", mapev("u", A, A + 0xffff, "00000000aaaa0001")),
        trace_line("Hyprland", 1000, 1000, 100.5, "amdgpu_vm_bo_map", mapev("m", B, B + 0xff, "00000000bbbb0001")),
        trace_line("Hyprland:cs0", 1007, 1000, 100.9, "amdgpu_cs_ioctl", "sched_job=1, timeline=gfx_0.1.0, context=1, seqno=4713"),
        # after the fault (between fault and freeze): must be ignored
        trace_line("Hyprland", 1000, 1000, 101.05, "amdgpu_vm_bo_map", mapev("m", C, C + 0xff, "00000000cccc0001")),
        trace_line("Hyprland", 1000, 1000, 101.06, "amdgpu_vm_bo_unmap", mapev("u", B, B + 0xff, "00000000bbbb0001")),
        # hyprlock maps something unrelated; record-tgid unknown -> falls back to pid (= tgid for main thread)
        trace_line("hyprlock", 2000, None, 100.0, "amdgpu_vm_bo_map", mapev("m", 0x800500000, 0x8005000ff)),
        # sign-extended (hole) VA must be masked to 48 bit
        trace_line("Hyprland", 1000, 1000, 100.6, "amdgpu_vm_bo_map",
                   mapev("m", 0xfffff800600000, 0xfffff8006000ff, "00000000eeee0001")),
    ]
    return "".join(T)


FAILS = []


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def main():
    work = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "scratch", "test-analyzer"))
    if os.path.isdir(work):
        shutil.rmtree(work)
    inc = os.path.join(work, "20261221-160000")
    os.makedirs(inc)

    # 1. parser
    p = probe.LogParser()
    for ts, msg in kernel_log():
        p.feed(ts, msg)
    ev = p.as_dict()
    check(len(ev["faults"]) == 6, "6 faults parsed")
    check(all("pid" in f and "addr" in f for f in ev["faults"]), "every fault has pid + addr")
    f0 = ev["faults"][0]
    check(f0.get("PERMISSION_FAULTS") == "0x3" and f0.get("utcl2_client") == "TCP (0x8)"
          and f0.get("status") == "0x00601031" and f0.get("RW") == "0x0", "fault 0 status fields")
    check(f0["addr"] == (A + 5) << 12, "fault 0 address")
    t = ev["timeouts"][0] if ev["timeouts"] else {}
    check(t.get("process") == "Hyprland" and t.get("pid") == 1000 and t.get("thread") == "Hyprland:cs0",
          "timeout 'Process information:' line parsed (got %r)" % t.get("process"))
    check(len(ev["resets"]) == 2, "2 reset lines")

    # parse-log self-test path (journalctl -k -o short-monotonic format)
    with open(os.path.join(work, "kernel-monotonic.txt"), "w") as f:
        for ts, msg in kernel_log():
            f.write("[%12.6f] host kernel: %s\n" % (ts, msg))

    # 2. trace parser
    with open(os.path.join(inc, "ftrace.txt"), "w") as f:
        f.write(ftrace())
    maps, stats, t_first, t_last = probe.parse_trace(os.path.join(inc, "ftrace.txt"))
    check(stats.get("amdgpu_vm_bo_map") == 5 and stats.get("amdgpu_vm_bo_unmap") == 2
          and stats.get("amdgpu_cs_ioctl") == 1, "trace event counts %r" % stats)
    check(len(maps) == 8, "8 VA events extracted (got %d)" % len(maps))
    check(all(m[2] == 1000 for m in maps if m[3].startswith("Hyprland")), "tgid used for cs0 thread")
    check(any(m[2] == 2000 for m in maps), "unknown tgid falls back to pid")
    check(any(m[4] == 0x800600000 for m in maps), "hole VA masked to 48 bit")

    # 3. full analyze()
    with open(os.path.join(inc, "events.json"), "w") as f:
        json.dump(ev, f)
    out = probe.analyze(inc)
    print("-" * 72)
    print(out)
    print("-" * 72)
    sec = {}
    cur = None
    for l in out.splitlines():
        if l.startswith("process "):
            cur = l.split()[1]
            sec[cur] = []
        elif cur and l.startswith("  "):
            sec[cur].append(l)
        else:
            cur = None
    hy = "\n".join(sec.get("Hyprland", []))
    check("0x800100005..0x800100005: UNMAPPED 0.800s before fault" in hy and "bo=00000000aaaa0001" in hy,
          "Hyprland A+5: UNMAPPED 0.8 s before")
    check("0x800200001..0x800200001: still MAPPED" in hy, "Hyprland B+1: still MAPPED (later unmap ignored)")
    # C+1 and D share the same nearest pre-fault mapping (B) -> one grouped NEVER line
    check("2 page(s) 0x800300001..0x800400010: NEVER mapped in window  [nearest amdgpu_vm_bo_map pages "
          "0x800200000-0x8002000ff" in hy, "Hyprland C+1 + D: NEVER, grouped (map after fault ignored)")
    check(hy.count("page(s)") == 3, "Hyprland: exactly 3 verdict groups")
    check("ftrace window: 99.000 .. 101.060" in out, "ftrace window uses min/max ts")
    check("fault pages pid 1000: 4," in out and "fault pages pid 2000: 1," in out, "fault span per process")
    check("2 after first fault, ignored" in out, "late events counted")
    hl = "\n".join(sec.get("hyprlock", []))
    check("0x800200001..0x800200001: NEVER" in hl and "MAPPED" not in hl,
          "hyprlock B+1: NEVER (Hyprland's mapping not used)")
    check("no map/unmap events of this process" in "\n".join(sec.get("niri", [])), "niri: no-events message")
    check("timeout: ring gfx_0.1.0 signaled=4711 emitted=4713 by Hyprland/Hyprland:cs0" in out, "timeout line")
    check(os.path.exists(os.path.join(inc, "summary.txt")), "summary.txt written")

    # 4. grouping: contiguous fault range in one unmapped BO -> one group line
    faults = [{"ts": 101.0 + i * 1e-4, "pid": 1000, "process": "Hyprland", "addr": (A + 0x10 + i) << 12}
              for i in range(50)]
    g = [l for l in probe.correlate(faults, maps) if "page(s)" in l and "UNMAPPED" in l]
    check(len(g) == 1 and g[0].strip().startswith("50 page(s)"), "50 contiguous pages -> one UNMAPPED group")

    # 5. no trace at all
    os.remove(os.path.join(inc, "ftrace.txt"))
    out2 = probe.analyze(inc)
    check(out2.count("no map/unmap events of this process") == 3, "missing ftrace: per-process message x3")

    print("\n%d failure(s)" % len(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
