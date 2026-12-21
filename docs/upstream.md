# Upstream references (checked 2026-12-21)

| Ref | What | Status | Relation |
|---|---|---|---|
| [mesa #16642](https://gitlab.freedesktop.org/mesa/mesa/-/work_items/16642) | RX 6700 XT, KWin+Hyprland, TCP/0x3, gfx_0.1.0, "since 26.2.4" | open | Closest match. Report target (T-11). |
| [mesa #16584](https://gitlab.freedesktop.org/mesa/mesa/-/work_items/16584) | RX 6700 XT, Hyprland, faults persist after swapping the card | open | Argues against hardware. |
| [drm/amd #6066](https://gitlab.freedesktop.org/drm/amd/-/work_items/6066) | RX 6700 XT, gfx_0.1.0 timeouts, MODE1 | open | Same symptom. |
| [drm/amd #5761](https://gitlab.freedesktop.org/drm/amd/-/work_items/5761) | RX 6700 XT, 0x3, KWin/Chrome/DXVK, Mesa 26.2.1-2 | open | Same symptom on older Mesa → downgrade to 26.2 unlikely to help. |
| [mesa #16973](https://gitlab.freedesktop.org/mesa/mesa/-/work_items/16973) | Raphael iGPU, cosmic-comp, identical signature | closed | Author retracted TCC-alignment patch; fixed for him by !44933 on 26.3.1. Mesa dev: try main. |
| [mesa !44933](https://gitlab.freedesktop.org/mesa/mesa/-/merge_requests/44933) | radeonsi: invalidate I$/SMEM$/VMEM$ at IB start on all gfx levels (57fd1125) | merged | **In 26.3.0+, so in 26.3.2.** Author only reproduced with compositor on iGPU; dGPU ran clean for him. |
| [mesa !46007](https://gitlab.freedesktop.org/mesa/mesa/-/merge_requests/46007) | radeonsi flush/cache-invalidate fixes | merged | 3/5 commits in 26.3.2 (the cache/flush ones); missing 2 are a perf removal and a refactor. |
