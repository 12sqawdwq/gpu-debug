# gpu-debug: amdgpu GPUVM page faults on Navi 22 (RX 6700 XT)

Investigation workspace for recurring `[gfxhub] page fault` → `ring gfx_0.1.0 timeout`
→ compositor `SIGABRT` → back to SDDM.

## Symptom (stable signature)
```
[gfxhub] page fault (src_id:0 ring:24 vmid:6 pasid:N)
 Process <compositor> pid N thread <compositor>:cs0
 Faulty UTCL2 client ID: TCP (0x8)
 PERMISSION_FAULTS: 0x3  MAPPING_ERROR: 0x0  WALKER_ERROR: 0x0  RW: 0x0
ring gfx_0.1.0 timeout -> ring reset (sometimes MODE1, VRAM lost)
libgallium: "The CS has cancelled because the context is lost ... guilty of a hard recovery"
```
Reproduces on Hyprland 0.57.2 and niri 26.04, kernel 7.3.9 and 6.18.68-lts, Mesa 26.3.2.
Occasionally also hyprlock, WebKitWebProcess, antigravity-app.

## Environment
- Arch Linux, systemd-boot, i5-14600KF (no iGPU)
- RX 6700 XT, Navi 22 / gfx1031, PCI `0000:03:00.0`, ReBAR on, PCIe 4.0 x16
- mesa / vulkan-radeon 1:26.3.2-2, llvm-libs 23.1.7-3, libdrm 2.4.134, linux-firmware-amdgpu 20261124
- Fresh install 2026-12-17; faults since day 1 (no known-good baseline on this install)

## Current status
See [TASKS.md](TASKS.md) (task board) and [docs/findings.md](docs/findings.md) (evidence).

## Layout
| Path | Content |
|---|---|
| `AGENTS.md` | Rules for every agent working in this repo — read first |
| `TASKS.md` | Task board: IDs, owner, status, deliverable |
| `docs/findings.md` | Evidence and conclusions, with confidence |
| `docs/upstream.md` | Upstream issues / MRs and how they relate |
| `docs/changes.md` | Every change applied to the live system + rollback |
| `probe/` | Kernel-level fault probe (systemd service, ftrace, devcoredump) |
| `incidents/` | One dir per captured incident (summaries committed, raw data ignored) |
| `scratch/` | Untracked temp space |
