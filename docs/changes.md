# Changes to the live system

Every applied or proposed change, with rollback. Proposals need user approval before applying.

## Applied

### C-01 (2026-12-21) AMD_DEBUG=nodcc / RADV_DEBUG=nodcc
- `~/.config/environment.d/90-amdgpu-debug.conf` (systemd user env; niri-session / uwsm)
- block appended to end of `~/.zprofile` (SDDM `start-hyprland` path reads the zsh login profile)
- Verify: `tr '\0' '\n' < /proc/$(pgrep -x Hyprland || pgrep -x niri)/environ | grep DEBUG`
- Rollback: delete the conf file and the marked block in `~/.zprofile`, log in again.
- Status: verified missing after first reboot (Hyprland via start-hyprland); `.zprofile` fix added,
  **needs re-verify after next login**.

## Proposed

### P-01 amdgpu-probe system service (T-02/T-03)
Not written yet. Will install `probe/amdgpu-probe.py` to `/usr/local/lib/amdgpu-probe/`,
a unit in `/etc/systemd/system/`, output in `/var/lib/amdgpu-probe/`. Rollback via `probe/uninstall.sh`.
