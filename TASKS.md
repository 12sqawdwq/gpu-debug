# Task board

Status: `todo` · `doing` · `blocked` · `done`. Owner: agent name or `user`.

| ID | Task | Owner | Status | Deliverable / result |
|---|---|---|---|---|
| T-01 | Probe: finish + test analyzer address correlation (per-process VM filter, grouped verdicts) | claude | done | Fixed: per-process VM correlation, pre-fault events only, timeout `Process information:` parse, per-process span, ts-sorted trace, trace_clock check. `probe/test_analyzer.py` (synthetic, 26 checks) passes. |
| T-02 | Probe: systemd unit + install/uninstall scripts (staged in `probe/`, not installed) | claude | done | Staged `probe/amdgpu-probe.service`, `install.sh`, `uninstall.sh` (+ SIGTERM teardown fix). `bash -n` + `systemd-analyze verify` clean; not installed. Proposal P-01 in `docs/changes.md`. |
| T-03 | Probe: user installs with sudo, verify service running, ftrace events enabled | user | done | Installed 2026-12-21 15:42 (C-02); service active, 9 tracepoints on, trace_clock local. |
| T-04 | Collect ≥1 incident with probe; commit `summary.txt` to `incidents/` | user + any | todo (probe running, waiting for a fault) | `incidents/<stamp>/summary.txt` |
| T-05 | Decode incident: map fault VA to map/unmap trace + devcoredump ring/IB | — | blocked (T-04) | findings update |
| T-06 | Source review: radeonsi descriptor upload / IB-start cache invalidation on gfx10.3 dGPU in 26.3.2 vs main (what !44933, !46007 cover; gaps for gfx_0.1.0 high-prio queue) | — | todo | `docs/source-review.md` |
| T-07 | Source review: kernel gmc_v10 fault decode + ring reset / guilty-context path (6.18, 7.3) | — | todo | `docs/kernel-review.md` |
| T-08 | Upstream watch: re-check mesa #16642, #16584, drm/amd #5761, #6066 for fixes/workarounds | — | todo | `docs/upstream.md` update |
| T-09 | nodcc A/B: record fault counts with `AMD_DEBUG=nodcc` active (started 2026-12-21 ~14:40) | user | doing | fault count/day in findings |
| T-10 | Proposal: build Mesa main (mesa-git) side by side, as requested by Mesa dev in #16973 | — | todo | proposal in `docs/changes.md` (needs approval) |
| T-11 | Upstream report: comment on mesa #16642 with 26.3.2 + dGPU evidence and devcoredump | — | blocked (T-05) | draft in `docs/report-draft.md`, user posts |
