#!/usr/bin/python3 -I
"""amdgpu fault probe.

Runs as root (systemd system service). Watches /dev/kmsg for amdgpu GPUVM page
faults / ring timeouts / resets and, for every incident, collects:

  1. a frozen ftrace ring buffer of GPU VA map/unmap/BO-move/CS events that
     happened *before* the fault (so we can tell use-after-unmap from
     "address was never mapped" = stale/garbage descriptor),
  2. debugfs state while the ring is still hung (fence info, ring contents,
     per-process GEM/VM info),
  3. user-space context of the faulting process and every GPU client
     (AMD_DEBUG/RADV_DEBUG state, Mesa library actually mapped, DRM fdinfo),
  4. the amdgpu devcoredump after the reset,
  5. the surrounding journal,
then runs the analyzer and writes summary.txt.

Subcommands:
  amdgpu-probe.py daemon            run the probe (root)
  amdgpu-probe.py analyze DIR       (re)analyze an incident directory
  amdgpu-probe.py parse-log FILE    self-test: parse kernel log text, print incidents
"""
import glob
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import time

PCI = os.environ.get("PROBE_PCI", "0000:03:00.0")
OUT_ROOT = os.environ.get("PROBE_OUT", "/var/lib/amdgpu-probe")
OUT_GROUP = os.environ.get("PROBE_GROUP", "")
TRACE_ROOT = "/sys/kernel/tracing"
INSTANCE = "amdgpu_probe"
TRACE_BUF_KB = int(os.environ.get("PROBE_TRACE_KB", "4096"))   # per CPU
QUIET_CLOSE_S = 60      # close incident after this long without new amdgpu lines
MAX_INCIDENT_S = 300    # hard cap
DEVCD_WAIT_S = 120

# Tracepoints to record (enabled only if present on the running kernel).
TRACE_EVENTS = [
    "amdgpu/amdgpu_vm_bo_map",
    "amdgpu/amdgpu_vm_bo_unmap",
    "amdgpu/amdgpu_vm_bo_update",
    "amdgpu/amdgpu_vm_bo_mapping",
    "amdgpu/amdgpu_bo_move",
    "amdgpu/amdgpu_bo_create",
    "amdgpu/amdgpu_cs_ioctl",
    "amdgpu/amdgpu_sched_run_job",
    "amdgpu/amdgpu_vm_flush",
]

# debugfs files that are safe to read (NEVER amdgpu_gpu_recover / amdgpu_evict_*).
DEBUGFS_SAFE = [
    "amdgpu_fence_info", "amdgpu_gem_info", "amdgpu_vm_info", "amdgpu_sa_info",
    "clients", "amdgpu_firmware_info", "amdgpu_pm_info",
    "amdgpu_ring_gfx_0.0.0", "amdgpu_ring_gfx_0.1.0",
]

ENV_KEEP = re.compile(r"^(AMD_|RADV_|MESA_|GALLIUM_|LIBGL_|__EGL|EGL_|WAYLAND_DISPLAY=|XDG_CURRENT_DESKTOP=|XDG_SESSION_TYPE=|DISPLAY=|WEBKIT_|ELECTRON_|OZONE|QT_QPA_PLATFORM=|GDK_BACKEND=|vblank_mode=)")

# ---------------------------------------------------------------- kernel log parsing
R_FAULT = re.compile(r"\[(gfxhub|mmhub)\] page fault \(src_id:(\d+) ring:(\d+) vmid:(\d+) pasid:(\d+)\)")
# Fault: "Process X pid N thread Y pid M"; ring timeout: "Process information: process X pid N thread Y pid M".
R_PROC = re.compile(r"Process (?:information: process )?(.+?) pid (\d+) thread (.+?) pid (\d+)")
R_ADDR = re.compile(r"in page starting at address 0x([0-9a-fA-F]+) from client (0x[0-9a-fA-F]+) \((\w+)\)")
R_STATUS = re.compile(r"PROTECTION_FAULT_STATUS:\s*(0x[0-9a-fA-F]+)")
R_CLIENT = re.compile(r"Faulty UTCL2 client ID: (.+)$")
R_FIELD = re.compile(r"\b(MORE_FAULTS|WALKER_ERROR|PERMISSION_FAULTS|MAPPING_ERROR|RW): (0x[0-9a-fA-F]+)")
R_TIMEOUT = re.compile(r"ring (\S+) timeout, signaled seq=(\d+), emitted seq=(\d+)")
R_RESET = re.compile(r"(Ring \S+ reset (?:succeeded|failed)|Starting \S+ ring reset|MODE1 reset|MODE2 reset|GPU reset\(\d+\) succeeded|GPU reset begin|VRAM is lost[^\n]*|device wedged[^\n]*|GPU recovery disabled|Ring \S+ reset failure)")
R_AMDGPU = re.compile(r"amdgpu|gmc_v\d+|drm\]")


class LogParser:
    """Incrementally groups amdgpu kernel lines into structured events."""

    def __init__(self):
        self.faults = []
        self.timeouts = []
        self.resets = []
        self.cur = None

    def feed(self, ts, msg):
        m = R_FAULT.search(msg)
        if m:
            self.cur = {"ts": ts, "hub": m.group(1), "src_id": int(m.group(2)), "ring": int(m.group(3)),
                        "vmid": int(m.group(4)), "pasid": int(m.group(5))}
            self.faults.append(self.cur)
            return "fault"
        m = R_TIMEOUT.search(msg)
        if m:
            ev = {"ts": ts, "ring": m.group(1), "signaled": int(m.group(2)), "emitted": int(m.group(3))}
            self.timeouts.append(ev)
            self.cur = ev
            return "timeout"
        m = R_PROC.search(msg)
        if m and self.cur is not None and "process" not in self.cur:
            self.cur.update({"process": m.group(1), "pid": int(m.group(2)), "thread": m.group(3), "tid": int(m.group(4))})
            return "info"
        if self.cur is not None and "hub" in self.cur:
            m = R_ADDR.search(msg)
            if m and "addr" not in self.cur:
                self.cur.update({"addr": int(m.group(1), 16), "client_raw": m.group(2), "client_blk": m.group(3)})
                return "info"
            m = R_STATUS.search(msg)
            if m:
                self.cur["status"] = m.group(1)
                return "info"
            m = R_CLIENT.search(msg)
            if m:
                self.cur["utcl2_client"] = m.group(1).strip()
                return "info"
            fm = R_FIELD.findall(msg)
            if fm:
                for k, v in fm:
                    self.cur[k] = v
                return "info"
        m = R_RESET.search(msg)
        if m:
            self.resets.append({"ts": ts, "what": m.group(1).strip()})
            return "reset"
        if "amdgpu" in msg:
            return "other"
        return None

    def as_dict(self):
        return {"faults": self.faults, "timeouts": self.timeouts, "resets": self.resets}


# ---------------------------------------------------------------- helpers
def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def wr(path, data, mode="w"):
    with open(path, mode) as f:
        f.write(data)


def rd(path, default=""):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return default


def run(cmd, out=None, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        data = r.stdout
    except Exception as e:  # noqa: BLE001
        data = ("ERROR: %r\n" % (e,)).encode()
    if out:
        with open(out, "wb") as f:
            f.write(data)
    return data


def copy_timeout(src, dst, timeout=5):
    """Copy a debugfs/tracefs file via a child process so a blocked read can't hang us."""
    try:
        with open(dst, "wb") as f:
            subprocess.run(["cat", src], stdout=f, stderr=subprocess.DEVNULL, timeout=timeout)
        return True
    except Exception as e:  # noqa: BLE001
        wr(dst + ".error", repr(e))
        return False


def find_debugfs():
    for d in glob.glob("/sys/kernel/debug/dri/*"):
        if PCI in rd(os.path.join(d, "name")):
            return d
    return None


def find_drm_dev():
    return "/sys/bus/pci/devices/%s" % PCI


# ---------------------------------------------------------------- ftrace
class Tracer:
    def __init__(self):
        self.dir = os.path.join(TRACE_ROOT, "instances", INSTANCE)
        self.enabled = []

    def setup(self):
        if not os.path.isdir(self.dir):
            os.mkdir(self.dir)
        wr(os.path.join(self.dir, "tracing_on"), "0")
        wr(os.path.join(self.dir, "buffer_size_kb"), str(TRACE_BUF_KB))
        for opt in ("record-tgid",):
            p = os.path.join(self.dir, "options", opt)
            if os.path.exists(p):
                wr(p, "1")
        for ev in TRACE_EVENTS:
            p = os.path.join(self.dir, "events", ev, "enable")
            if os.path.exists(p):
                wr(p, "1")
                self.enabled.append(ev)
        wr(os.path.join(self.dir, "trace"), "")
        wr(os.path.join(self.dir, "tracing_on"), "1")
        log("ftrace instance ready, events:", ", ".join(self.enabled) or "NONE")

    def freeze(self):
        wr(os.path.join(self.dir, "tracing_on"), "0")

    def dump(self, dst):
        copy_timeout(os.path.join(self.dir, "trace"), dst, timeout=60)

    def resume(self):
        wr(os.path.join(self.dir, "trace"), "")
        wr(os.path.join(self.dir, "tracing_on"), "1")

    def teardown(self):
        try:
            wr(os.path.join(self.dir, "tracing_on"), "0")
            for ev in self.enabled:
                wr(os.path.join(self.dir, "events", ev, "enable"), "0")
            os.rmdir(self.dir)
        except OSError:
            pass


# ---------------------------------------------------------------- user-space context
def proc_info(pid):
    base = "/proc/%d" % pid
    info = {"pid": pid}
    info["comm"] = rd(base + "/comm").strip()
    info["cmdline"] = rd(base + "/cmdline").replace("\0", " ").strip()[:400]
    try:
        info["exe"] = os.readlink(base + "/exe")
    except OSError:
        info["exe"] = None
    env = rd(base + "/environ").split("\0")
    info["env"] = sorted(e for e in env if ENV_KEEP.match(e))
    maps = rd(base + "/maps")
    info["mesa_libs"] = sorted({l.split()[-1] for l in maps.splitlines()
                                if re.search(r"libgallium|libvulkan_radeon|radeonsi|libEGL_mesa|libGLX_mesa", l)})
    fdinfo = []
    try:
        for fd in os.listdir(base + "/fd"):
            try:
                tgt = os.readlink("%s/fd/%s" % (base, fd))
            except OSError:
                continue
            if tgt.startswith("/dev/dri/"):
                fi = rd("%s/fdinfo/%s" % (base, fd))
                fdinfo.append({"fd": int(fd), "dev": tgt,
                               "info": [l for l in fi.splitlines() if l.startswith("drm-")]})
    except OSError:
        pass
    info["drm_fds"] = fdinfo
    return info


def gpu_clients():
    out = []
    for p in glob.glob("/proc/[0-9]*"):
        pid = int(p.rsplit("/", 1)[1])
        try:
            fds = os.listdir(p + "/fd")
        except OSError:
            continue
        hit = False
        for fd in fds:
            try:
                if os.readlink("%s/fd/%s" % (p, fd)).startswith("/dev/dri/"):
                    hit = True
                    break
            except OSError:
                pass
        if hit:
            out.append(proc_info(pid))
    return out


# ---------------------------------------------------------------- incident
class Incident:
    def __init__(self, tracer, first_ts, first_msg):
        self.t0 = time.time()
        self.last = self.t0
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.dir = os.path.join(OUT_ROOT, stamp)
        os.makedirs(self.dir, exist_ok=True)
        self.tracer = tracer
        self.parser = LogParser()
        self.klines = []
        self.devcd = False
        self.timed_out = False
        self.reset_seen = False
        self.feed(first_ts, first_msg)

    def feed(self, ts, msg):
        self.klines.append("[%12.6f] %s" % (ts, msg))
        kind = self.parser.feed(ts, msg)
        if kind:
            self.last = time.time()
        if kind == "timeout":
            self.timed_out = True
        if kind == "reset":
            self.reset_seen = True
        return kind

    def fast_capture(self):
        """Runs right after the first fault, while the ring is (probably) still hung."""
        t = time.time()
        self.tracer.freeze()
        dfs = find_debugfs()
        if dfs:
            d = os.path.join(self.dir, "debugfs")
            os.makedirs(d, exist_ok=True)
            for name in DEBUGFS_SAFE:
                src = os.path.join(dfs, name)
                if os.path.exists(src):
                    copy_timeout(src, os.path.join(d, name), timeout=5)
        log("fast capture done in %.2fs" % (time.time() - t))

    def slow_capture(self):
        pid = None
        for f in self.parser.faults:
            if "pid" in f:
                pid = f["pid"]
                break
        if pid:
            wr(os.path.join(self.dir, "faulting_process.json"), json.dumps(proc_info(pid), indent=1))
        wr(os.path.join(self.dir, "gpu_clients.json"), json.dumps(gpu_clients(), indent=1))
        self.tracer.dump(os.path.join(self.dir, "ftrace.txt"))
        self.tracer.resume()
        meta = {
            "probe_started_incident": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.t0)),
            "kernel": os.uname().release,
            "cmdline": rd("/proc/cmdline").strip(),
            "pkgs": run(["pacman", "-Q", "mesa", "vulkan-radeon", "libdrm", "linux-firmware-amdgpu",
                         "hyprland", "niri", "aquamarine", "xorg-xwayland"]).decode(errors="replace").splitlines(),
            "trace_events": self.tracer.enabled,
            # fault ts (kmsg, local_clock) vs trace ts are only comparable with the "local" clock
            "trace_clock": rd(os.path.join(self.tracer.dir, "trace_clock")).strip(),
            "trace_buf_kb_per_cpu": TRACE_BUF_KB,
            "pm": {k: rd(os.path.join(find_drm_dev(), k)).strip()
                   for k in ("power_dpm_force_performance_level", "current_link_speed", "current_link_width")},
        }
        wr(os.path.join(self.dir, "meta.json"), json.dumps(meta, indent=1))

    def poll_devcoredump(self):
        if self.devcd:
            return
        cands = [os.path.join(find_drm_dev(), "devcoredump", "data")] + glob.glob("/sys/class/devcoredump/devcd*/data")
        for c in cands:
            if os.path.exists(c):
                dst = os.path.join(self.dir, "devcoredump.txt")
                if copy_timeout(c, dst, timeout=30) and os.path.getsize(dst) > 0:
                    self.devcd = True
                    log("devcoredump saved:", c)
                    try:
                        wr(c, "1")   # free it so the next hang can produce a new one
                    except OSError:
                        pass
                    return

    def should_close(self):
        now = time.time()
        if now - self.t0 > MAX_INCIDENT_S:
            return True
        if now - self.last < QUIET_CLOSE_S:
            return False
        if (self.timed_out or self.reset_seen) and not self.devcd and now - self.t0 < DEVCD_WAIT_S:
            return False
        return True

    def close(self):
        wr(os.path.join(self.dir, "kernel.log"), "\n".join(self.klines) + "\n")
        wr(os.path.join(self.dir, "events.json"), json.dumps(self.parser.as_dict(), indent=1))
        since = int(self.t0) - 120
        run(["journalctl", "-b", "--no-pager", "-o", "short-precise",
             "--since", "@%d" % since, "--until", "@%d" % int(time.time())],
            out=os.path.join(self.dir, "journal.txt"), timeout=60)
        run(["coredumpctl", "list", "--no-pager", "--since", "@%d" % since],
            out=os.path.join(self.dir, "coredumps.txt"), timeout=30)
        try:
            analyze(self.dir)
        except Exception as e:  # noqa: BLE001
            wr(os.path.join(self.dir, "summary.txt"), "analyzer failed: %r\n" % (e,))
        fix_perms(self.dir)
        log("incident closed:", self.dir)


def fix_perms(path):
    if not OUT_GROUP:
        return
    try:
        gid = int(OUT_GROUP) if OUT_GROUP.isdigit() else __import__("grp").getgrnam(OUT_GROUP).gr_gid
    except (KeyError, ValueError):
        return
    for root, dirs, files in os.walk(path):
        for n in [root] + [os.path.join(root, f) for f in files]:
            try:
                os.chown(n, 0, gid)
                os.chmod(n, 0o750 if os.path.isdir(n) else 0o640)
            except OSError:
                pass


# ---------------------------------------------------------------- daemon
def kmsg_records(fd):
    """Yield (ts_seconds, message) from /dev/kmsg; returns on timeout (1s)."""
    r, _, _ = select.select([fd], [], [], 1.0)
    if not r:
        return
    while True:
        try:
            rec = os.read(fd, 8192)
        except BlockingIOError:
            return
        except BrokenPipeError:      # records were overwritten; continue from next
            continue
        if not rec:
            return
        line = rec.decode(errors="replace")
        head, _, msg = line.partition(";")
        parts = head.split(",")
        try:
            ts = int(parts[2]) / 1e6
        except (IndexError, ValueError):
            ts = 0.0
        yield ts, msg.split("\n", 1)[0]


def daemon():
    if os.geteuid() != 0:
        sys.exit("must run as root")
    # systemctl stop sends SIGTERM; turn it into SystemExit so the finally: teardown runs
    # (otherwise the ftrace instance and its events stay enabled).
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    os.makedirs(OUT_ROOT, exist_ok=True)
    fix_perms(OUT_ROOT)
    tracer = Tracer()
    tracer.setup()
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    os.lseek(fd, 0, os.SEEK_END)
    log("watching /dev/kmsg for amdgpu %s faults; output -> %s" % (PCI, OUT_ROOT))
    inc = None
    try:
        while True:
            for ts, msg in kmsg_records(fd):
                if inc is None:
                    if R_FAULT.search(msg) or R_TIMEOUT.search(msg) or "GPU reset begin" in msg:
                        log("TRIGGER:", msg[:160])
                        inc = Incident(tracer, ts, msg)
                        inc.fast_capture()
                        inc.slow_capture()
                elif R_AMDGPU.search(msg):
                    inc.feed(ts, msg)
            if inc is not None:
                if inc.timed_out or inc.reset_seen:
                    inc.poll_devcoredump()
                if inc.should_close():
                    inc.close()
                    inc = None
    finally:
        tracer.teardown()


# ---------------------------------------------------------------- analyzer
R_TRACE = re.compile(r"^\s*(?P<comm>.+?)-(?P<pid>\d+)\s+(?:\(\s*(?P<tgid>[\d-]+)\)\s+)?\[(?P<cpu>\d+)\]\s+(?:\S+\s+)?(?P<ts>\d+\.\d+):\s+(?P<ev>\w+):\s+(?P<args>.*)$")
HOLE_MASK_PAGES = (1 << 36) - 1   # 48-bit VA in 4 KiB pages


def parse_trace(path):
    maps = []   # (ts, ev, tgid, comm, start, last, bo)
    stats = {}
    first_ts = last_ts = None
    if not os.path.exists(path):
        return maps, stats, None, None
    with open(path, errors="replace") as f:
        for line in f:
            m = R_TRACE.match(line)
            if not m:
                continue
            ts = float(m.group("ts"))
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            ev = m.group("ev")
            stats[ev] = stats.get(ev, 0) + 1
            a = m.group("args")
            tgid = m.group("tgid")
            tgid = int(tgid) if tgid and tgid.isdigit() else int(m.group("pid"))
            if ev in ("amdgpu_vm_bo_map", "amdgpu_vm_bo_unmap"):
                s = re.search(r"start=(?:0x)?([0-9a-fA-F]+)", a)
                l = re.search(r"last=(?:0x)?([0-9a-fA-F]+)", a)
                b = re.search(r"bo=(\S+?),", a)
                if s and l:
                    maps.append((ts, ev, tgid, m.group("comm"), int(s.group(1), 16) & HOLE_MASK_PAGES,
                                 int(l.group(1), 16) & HOLE_MASK_PAGES, b.group(1) if b else "?"))
            elif ev in ("amdgpu_vm_bo_update", "amdgpu_vm_bo_mapping"):
                s = re.search(r"soffs=(?:0x)?([0-9a-fA-F]+)", a)
                e = re.search(r"eoffs=(?:0x)?([0-9a-fA-F]+)", a)
                if s and e:
                    maps.append((ts, ev, tgid, m.group("comm"), int(s.group(1), 16) & HOLE_MASK_PAGES,
                                 int(e.group(1), 16) & HOLE_MASK_PAGES, "-"))
    # Per-CPU buffers are merged by ts on output, but don't rely on it: correlate() needs time order.
    maps.sort(key=lambda m: m[0])   # stable: equal timestamps keep file order
    return maps, stats, first_ts, last_ts


def correlate(faults, maps):
    """Classify every fault page against the faulting process's *own* VM events.

    Each process has its own GPU VM, so pages are grouped by faulting pid (tgid) and
    only that pid's map/unmap/update events count. Only events recorded at or before
    the page's first fault are used: the trace is frozen after the fault is detected,
    so later events (teardown, remaps) must not change the verdict.
    """
    out = []
    by_proc = {}
    no_pid = 0
    for f in faults:
        if "addr" not in f:
            continue
        if not f.get("pid"):
            no_pid += 1
            continue
        page = (f["addr"] >> 12) & HOLE_MASK_PAGES
        pages = by_proc.setdefault((f["pid"], f.get("process")), {})
        pages[page] = min(pages.get(page, f["ts"]), f["ts"])
    any_verdict = False
    for (pid, proc), pages in sorted(by_proc.items(), key=lambda kv: kv[0][0]):
        own = [m for m in maps if m[2] == pid]
        first_fault = min(pages.values())
        late = sum(1 for m in own if m[0] > first_fault)
        out.append("process %s pid %d: %d fault page(s), %d own VM event(s) in trace (%d after first fault, ignored)"
                   % (proc, pid, len(pages), len(own), late))
        if not own:
            out.append("  no map/unmap events of this process in trace -> mapping is older than the window,")
            out.append("  or tracepoints missing (check trace_events in meta.json). Consider a larger PROBE_TRACE_KB.")
            continue
        any_verdict = True
        groups = {}   # (category, event or None) -> [(page, fault_ts, dist)]
        for page, fts in sorted(pages.items()):
            before = [m for m in own if m[0] <= fts]
            hits = [m for m in before if m[4] <= page <= m[5]]
            if hits:
                lastev = hits[-1]   # trace is in time order
                cat = "UNMAPPED" if lastev[1] == "amdgpu_vm_bo_unmap" else "MAPPED"
                groups.setdefault((cat, lastev), []).append((page, fts, None))
            elif before:
                near = min(before, key=lambda m: min(abs(page - m[4]), abs(page - m[5])))
                dist = min(abs(page - near[4]), abs(page - near[5]))
                groups.setdefault(("NEVER", near), []).append((page, fts, dist))
            else:
                groups.setdefault(("NEVER", None), []).append((page, fts, None))
        order = {"UNMAPPED": 0, "MAPPED": 1, "NEVER": 2}
        for (cat, e), v in sorted(groups.items(), key=lambda kv: (order[kv[0][0]], kv[0][1] or ())):
            t = min(x[1] for x in v)
            if cat == "UNMAPPED":
                txt = "UNMAPPED %.3fs before fault  [bo=%s pages 0x%x-0x%x]" % (t - e[0], e[6], e[4], e[5])
            elif cat == "MAPPED":
                txt = "still MAPPED at fault  [last %s %.3fs before, pages 0x%x-0x%x]" % (e[1], t - e[0], e[4], e[5])
            elif e is None:
                txt = "NEVER mapped in window  [no own events before fault]"
            else:
                dists = [x[2] for x in v]
                txt = "NEVER mapped in window  [nearest %s pages 0x%x-0x%x, %d..%d pages from it]" % (
                    e[1], e[4], e[5], min(dists), max(dists))
            out.append("  %3d page(s) 0x%x..0x%x: %s" % (len(v), v[0][0], v[-1][0], txt))
    if no_pid:
        out.append("%d fault record(s) without process info skipped" % no_pid)
    if any_verdict:
        out.append("")
        out.append("interpretation hints:")
        out.append("  UNMAPPED before fault  -> GPU still used a buffer after it was unmapped (lifetime / use-after-free).")
        out.append("  NEVER mapped           -> address came from a stale or garbage descriptor (cache-coherency class,")
        out.append("                            like mesa !44933), or the mapping is older than the trace window.")
        out.append("  still MAPPED           -> PTEs invalid although mapped (eviction/PTE update issue, or hardware).")
    return out


def analyze(d):
    ev = json.load(open(os.path.join(d, "events.json")))
    faults = ev["faults"]
    lines = []
    P = lines.append
    P("amdgpu incident %s" % os.path.basename(d.rstrip("/")))
    P("=" * 72)
    meta = {}
    if os.path.exists(os.path.join(d, "meta.json")):
        meta = json.load(open(os.path.join(d, "meta.json")))
        P("kernel: %s" % meta.get("kernel"))
        tc = meta.get("trace_clock", "")
        if tc and "[local]" not in tc:
            P("WARNING: trace_clock is %r, not [local]: fault/trace timestamps are not comparable" % tc)
        for p in meta.get("pkgs", []):
            P("  " + p)
    P("")
    P("faults: %d   timeouts: %d   reset lines: %d" % (len(faults), len(ev["timeouts"]), len(ev["resets"])))
    procs = sorted({"%s(%s)/%s" % (f.get("process"), f.get("pid"), f.get("thread")) for f in faults})
    P("faulting contexts: " + ", ".join(procs))
    # The kernel rate-limits fault decoding: only some entries carry the status fields.
    sig = sorted({"%s %s client=%s PERM=%s MAP=%s WALK=%s RW=%s status=%s" % (
        f.get("hub"), f.get("client_blk"), f.get("utcl2_client"), f.get("PERMISSION_FAULTS"),
        f.get("MAPPING_ERROR"), f.get("WALKER_ERROR"), f.get("RW"), f.get("status")) for f in faults
        if "status" in f})
    for s in sig:
        P("signature: " + s)
    for t in ev["timeouts"]:
        P("timeout: ring %s signaled=%d emitted=%d by %s/%s" % (t["ring"], t["signaled"], t["emitted"],
                                                              t.get("process"), t.get("thread")))
    for r in ev["resets"]:
        P("reset:   [%0.3f] %s" % (r["ts"], r["what"]))
    # Fault VA ranges per process (each process has its own VM; a cross-process span is meaningless).
    for pid in sorted({f["pid"] for f in faults if "addr" in f and f.get("pid")}):
        addrs = sorted({f["addr"] for f in faults if "addr" in f and f.get("pid") == pid})
        P("fault pages pid %d: %d, range 0x%x .. 0x%x (span %d KiB)" % (
            pid, len(addrs), addrs[0], addrs[-1], (addrs[-1] - addrs[0]) // 1024 + 4))

    # nodcc / env state
    fp = os.path.join(d, "faulting_process.json")
    if os.path.exists(fp):
        pi = json.load(open(fp))
        P("")
        P("faulting process now: %s pid=%s exe=%s" % (pi.get("comm"), pi.get("pid"), pi.get("exe")))
        P("  env: " + (" ".join(pi.get("env") or []) or "(none of interest / process gone)"))
        P("  mesa: " + " ".join(pi.get("mesa_libs") or []))
    gc = os.path.join(d, "gpu_clients.json")
    if os.path.exists(gc):
        cl = json.load(open(gc))
        nod = [c["comm"] for c in cl if any(e.startswith("AMD_DEBUG=") and "nodcc" in e for e in c["env"])]
        no = [c["comm"] for c in cl if c["comm"] not in nod]
        P("GPU clients with AMD_DEBUG=nodcc: %s" % (", ".join(sorted(set(nod))) or "none"))
        P("GPU clients WITHOUT it:           %s" % (", ".join(sorted(set(no))) or "none"))

    # trace correlation
    maps, stats, t_first, t_last = parse_trace(os.path.join(d, "ftrace.txt"))
    P("")
    P("ftrace window: %s .. %s  events: %s" % (
        "%.3f" % t_first if t_first else "-", "%.3f" % t_last if t_last else "-",
        ", ".join("%s=%d" % kv for kv in sorted(stats.items())) or "none"))
    for l in correlate(faults, maps):
        P(l)
    P("")
    P("devcoredump: %s" % ("saved" if os.path.exists(os.path.join(d, "devcoredump.txt")) else "NOT captured"))
    wr(os.path.join(d, "summary.txt"), "\n".join(lines) + "\n")
    return "\n".join(lines)


def parse_log_selftest(path):
    """Parse 'journalctl -k -o short-monotonic' text and print grouped incidents."""
    r = re.compile(r"^\[\s*(\d+\.\d+)\]\s+\S+\s+kernel:\s+(.*)$")
    p = LogParser()
    for line in open(path, errors="replace"):
        m = r.match(line)
        if m:
            p.feed(float(m.group(1)), m.group(2))
    d = p.as_dict()
    print("faults=%d timeouts=%d resets=%d" % (len(d["faults"]), len(d["timeouts"]), len(d["resets"])))
    missing = [f for f in d["faults"] if not all(k in f for k in ("pid", "addr", "PERMISSION_FAULTS", "utcl2_client"))]
    print("faults missing fields: %d" % len(missing))
    for f in d["faults"][:2] + d["faults"][-1:]:
        print(json.dumps(f))
    for t in d["timeouts"][-3:]:
        print(json.dumps(t))
    for x in d["resets"][-5:]:
        print(json.dumps(x))


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "daemon":
        daemon()
    elif len(sys.argv) == 3 and sys.argv[1] == "analyze":
        print(analyze(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "parse-log":
        parse_log_selftest(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
