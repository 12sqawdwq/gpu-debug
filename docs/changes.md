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

### C-02 (2026-12-21 15:42) amdgpu-probe system service (from P-01, approved by user)
- Installed via `pkexec probe/install.sh --group <user group>` (polkit prompt, password entered by user),
  from commit c26622a.
- Verified: `amdgpu-probe.service` active + enabled, NRestarts=0, ~9 MiB RSS; all 9 tracepoints enabled
  in instance `amdgpu_probe`, `tracing_on=1`, `trace_clock` = `[local]`;
  `/var/lib/amdgpu-probe` 0750 root:<user group>.
- Rollback: `sudo probe/uninstall.sh` (keeps captures; `--purge` deletes them).

## Proposed

### P-01 amdgpu-probe system service (T-02/T-03) — APPLIED as C-02
Files (from `probe/`, tested offline only): `amdgpu-probe.py`, `amdgpu-probe.service`, `install.sh`, `uninstall.sh`.

What it changes on the system:
- `/usr/local/lib/amdgpu-probe/amdgpu-probe.py` (+ `README`)
- `/etc/systemd/system/amdgpu-probe.service` (enabled, `WantedBy=multi-user.target`)
- `/etc/default/amdgpu-probe` (`PROBE_PCI`, `PROBE_TRACE_KB`, `PROBE_GROUP`)
- `/var/lib/amdgpu-probe/` output (systemd `StateDirectory`, group-readable by `PROBE_GROUP`)
- While running: ftrace instance `/sys/kernel/tracing/instances/amdgpu_probe` (4 MiB/CPU,
  amdgpu VM/BO/CS tracepoints). Global trace buffer is untouched. Removed on stop.
- On incident: reads debugfs files in `DEBUGFS_SAFE` only (never `amdgpu_gpu_recover` / `amdgpu_evict_*`),
  copies devcoredump and writes `1` to its `data` to free it.

Apply:
```
cd ~/src/gpu-debug && sudo probe/install.sh            # options: --group G --pci 0000:03:00.0 --trace-kb 4096 --no-start
```
Verify (T-03): the script prints `systemctl status` and the enabled tracepoints; also
```
systemctl is-active amdgpu-probe; journalctl -u amdgpu-probe -b --no-pager | tail
```
Expect `ftrace instance ready, events: amdgpu/amdgpu_vm_bo_map, ...` and `trace_clock` showing `[local]`.

Rollback:
```
sudo probe/uninstall.sh            # keeps /var/lib/amdgpu-probe; add --purge to delete captures
```
