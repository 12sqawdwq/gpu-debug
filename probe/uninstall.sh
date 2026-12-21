#!/bin/bash
# Stop and remove the amdgpu fault probe. Keeps captured incidents unless --purge.
#   sudo probe/uninstall.sh [--purge]
set -euo pipefail

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

systemctl disable --now amdgpu-probe.service 2>/dev/null || true
rm -f /etc/systemd/system/amdgpu-probe.service /etc/default/amdgpu-probe
rm -rf /usr/local/lib/amdgpu-probe
systemctl daemon-reload
systemctl reset-failed amdgpu-probe.service 2>/dev/null || true

# Normally removed by the daemon on stop; clean up after a crash/kill.
INST=/sys/kernel/tracing/instances/amdgpu_probe
if [ -d "$INST" ]; then
    echo 0 > "$INST/tracing_on" || true
    rmdir "$INST" && echo "removed leftover ftrace instance" || echo "WARNING: could not remove $INST" >&2
fi

if [ "$PURGE" -eq 1 ]; then
    rm -rf /var/lib/amdgpu-probe
    echo "removed /var/lib/amdgpu-probe"
else
    echo "kept captured incidents in /var/lib/amdgpu-probe (use --purge to delete)"
fi
echo "amdgpu-probe uninstalled"
