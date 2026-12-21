# Findings

## Facts from this machine
- [confirmed] ~14 incidents 2026-12-17..21; every one: gfxhub, UTCL2 client TCP (0x8), read (`RW 0x0`),
  `PERMISSION_FAULTS 0x3`, `MAPPING_ERROR 0x0`, `WALKER_ERROR 0x0`, status `0x00601031`/`0x00301031`.
  Faulting page range is contiguous (~200 KiB). Source: `journalctl -k -b <n>`.
- [confirmed] Faulting context is mostly the compositor (`Hyprland:cs0`, `niri:cs0`) on `gfx_0.1.0`
  (high-priority gfx queue); also once each hyprlock, WebKitWebProcess, antigravity-app.
- [confirmed] Started on the day of install with Mesa 26.3.2-1; mesa -1 → -2 changed nothing.
- [confirmed] Compositor crashes are secondary: Hyprland asserts in `CGLFramebuffer::internalAlloc`
  after context loss; niri aborts in libgallium on context loss.
- [confirmed] No OC/UV: `ppfeaturemask 0xfff7bfff` (default), no LACT/CoreCtrl, DPM `auto`.
  PCIe 16 GT/s x16, no AER/MCE/RAS. ReBAR enabled (12272M VRAM visible).
- [confirmed] No obvious user-space trigger in the minute before each fault (journal).

## Excluded (do not re-test)
- Kernel regression (7.3.9 and 6.18.68-lts both fault).
- Single compositor bug (Hyprland and niri both fault).
- Shader cache corruption (caches cleared, rebooted).

## Interpretation
- [likely] `PERMISSION_FAULTS 0x3` + read + TCP = texture fetch from a VA without a valid PTE.
- [likely] Same class as upstream "stale descriptor via GPU cache" bugs (see docs/upstream.md):
  the descriptor read is stale/garbage, the texture address it yields is unmapped.
- [confirmed] The fixes a Mesa developer pointed to (!44933, relevant parts of !46007) are already in
  26.3.2 — so this machine hits a remaining variant (dGPU, gfx1031), or a different bug.
- [hypothesis] Not hardware: identical reports on other RX 6700 XT boards, one with a swapped card.
- [hypothesis] `AMD_DEBUG=nodcc` is unlikely to help under the stale-descriptor theory; kept as A/B.

## Open questions
1. Was the faulting VA ever mapped in the compositor's VM? (probe: ftrace map/unmap) → T-05
2. What did the hung IB / descriptor contain? (devcoredump) → T-05
3. Does Mesa main still fault? → T-10
