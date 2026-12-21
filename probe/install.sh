#!/bin/bash
# Install + start the amdgpu fault probe system service.
#   sudo probe/install.sh [--group GROUP] [--pci 0000:03:00.0] [--trace-kb 4096] [--no-start]
# GROUP gets read access to /var/lib/amdgpu-probe (default: primary group of $SUDO_USER).
# Rollback: sudo probe/uninstall.sh
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
LIB=/usr/local/lib/amdgpu-probe
UNIT=/etc/systemd/system/amdgpu-probe.service
ENVF=/etc/default/amdgpu-probe
GROUP=""
PCI=0000:03:00.0
TRACE_KB=4096
START=1

while [ $# -gt 0 ]; do
    case "$1" in
        --group) GROUP=$2; shift 2 ;;
        --pci) PCI=$2; shift 2 ;;
        --trace-kb) TRACE_KB=$2; shift 2 ;;
        --no-start) START=0; shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
if [ -z "$GROUP" ] && [ -n "${SUDO_USER:-}" ]; then
    GROUP=$(id -gn "$SUDO_USER")
fi
[[ "$PCI" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]] || { echo "bad --pci $PCI" >&2; exit 2; }
[[ "$TRACE_KB" =~ ^[0-9]+$ ]] || { echo "bad --trace-kb $TRACE_KB" >&2; exit 2; }
[ -z "$GROUP" ] || getent group "$GROUP" >/dev/null || { echo "no such group: $GROUP" >&2; exit 2; }

# Preflight (read-only)
[ -e "/sys/bus/pci/devices/$PCI" ] || { echo "PCI device $PCI not found" >&2; exit 1; }
[ "$(cat "/sys/bus/pci/devices/$PCI/vendor")" = 0x1002 ] || echo "WARNING: $PCI is not an AMD device" >&2
[ -d /sys/kernel/tracing/instances ] || echo "WARNING: tracefs not mounted at /sys/kernel/tracing" >&2
[ -d /sys/kernel/tracing/events/amdgpu ] || echo "WARNING: no amdgpu tracepoints in tracefs" >&2
[ -d /sys/kernel/debug/dri ] || echo "WARNING: debugfs dri not available (debugfs capture will be skipped)" >&2
/usr/bin/python3 -I -m py_compile "$SRC/amdgpu-probe.py"

install -d -m 0755 "$LIB"
install -m 0755 "$SRC/amdgpu-probe.py" "$LIB/amdgpu-probe.py"
printf 'amdgpu fault probe, installed from gpu-debug repo probe/. Output: /var/lib/amdgpu-probe/\n' > "$LIB/README"
install -m 0644 "$SRC/amdgpu-probe.service" "$UNIT"
umask 022
{
    echo "# written by gpu-debug probe/install.sh"
    echo "PROBE_PCI=$PCI"
    echo "PROBE_TRACE_KB=$TRACE_KB"
    echo "PROBE_GROUP=$GROUP"
} > "$ENVF"
find "$LIB" -name __pycache__ -prune -exec rm -rf {} +

systemctl daemon-reload
if [ "$START" -eq 1 ]; then
    systemctl enable --now amdgpu-probe.service
    sleep 2
    systemctl --no-pager --lines=8 status amdgpu-probe.service || true
    echo
    echo "ftrace instance:"
    for e in /sys/kernel/tracing/instances/amdgpu_probe/events/amdgpu/*/enable; do
        if [ -e "$e" ] && [ "$(cat "$e")" = 1 ]; then echo "  enabled: $(basename "$(dirname "$e")")"; fi
    done
    echo "  tracing_on=$(cat /sys/kernel/tracing/instances/amdgpu_probe/tracing_on 2>/dev/null || echo MISSING)"
    echo "  trace_clock: $(cat /sys/kernel/tracing/instances/amdgpu_probe/trace_clock 2>/dev/null || echo MISSING)"
else
    systemctl enable amdgpu-probe.service
    echo "installed, not started: sudo systemctl start amdgpu-probe.service"
fi
