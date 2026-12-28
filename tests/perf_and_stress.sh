#!/usr/bin/env bash
set -euo pipefail

BHV="/tmp/blood-hypervisor"
CH="/workspace/blood-hypervisor/.test-artifacts/cloud-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
WORK="/tmp/bhv_perf"
rm -rf "$WORK"
mkdir -p "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo reboot dd sync sleep grep cat awk; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done

# 1. 64 MiB virtio-blk sequential write + read throughput guest
cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
exec >/dev/ttyS0 2>&1
echo "STRESS_CPUS=$(grep -c ^processor /proc/cpuinfo)"
echo "STRESS_MEMKB=$(awk '/MemTotal/{print $2}' /proc/meminfo)"
t0=$(cat /proc/uptime | cut -d' ' -f1)
dd if=/dev/zero of=/dev/vda bs=1M count=64 2>/dev/null
t1=$(cat /proc/uptime | cut -d' ' -f1)
dd if=/dev/vda of=/dev/null bs=1M count=64 2>/dev/null
t2=$(cat /proc/uptime | cut -d' ' -f1)
echo "BLK64_WRITE t0=$t0 t1=$t1"
echo "BLK64_READ  t1=$t1 t2=$t2"
echo "PERF_DONE"
sleep 10
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/perf_initrd.cpio.gz")

run_blk64() {
  local name="$1"; local bin="$2"
  rm -f "$WORK/blk64.raw" "$WORK/$name.log"
  truncate -s 80M "$WORK/blk64.raw"
  "$bin" \
    --kernel "$KERNEL" --initramfs "$WORK/perf_initrd.cpio.gz" \
    --cpus boot=2,max=2 --memory size=256M,shared=off \
    --disk path="$WORK/blk64.raw",readonly=off,id=d0,serial=PERF64,image_type=raw \
    --serial file="$WORK/$name.log" --console off --seccomp true \
    --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" 2>/dev/null &
  local pid=$!
  for _ in $(seq 1 600); do
    if grep -q "PERF_DONE" "$WORK/$name.log" 2>/dev/null; then break; fi
    sleep 0.01
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  echo "=== 64 MiB VIRTIO-BLK: $name ==="
  grep -E "^(BLK64_|STRESS_)" "$WORK/$name.log" || cat "$WORK/$name.log"
}

run_blk64 "blood-hypervisor" "$BHV"
run_blk64 "cloud-hypervisor" "$CH"

echo "=== 4-vCPU + 4 GiB (>3 GiB split-slot RAM) STRESS TEST ==="
rm -f "$WORK/4g.log"
"$BHV" \
  --kernel "$KERNEL" --initramfs "$WORK/perf_initrd.cpio.gz" \
  --cpus boot=4,max=4 --memory size=4G,shared=off \
  --disk path="$WORK/blk64.raw",readonly=off,id=d0,serial=PERF64,image_type=raw \
  --serial file="$WORK/4g.log" --console off --seccomp true --landlock \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" 2>/dev/null &
pid4g=$!
for _ in $(seq 1 600); do
  if grep -q "PERF_DONE" "$WORK/4g.log" 2>/dev/null; then break; fi
  sleep 0.01
done
kill "$pid4g" 2>/dev/null || true
wait "$pid4g" 2>/dev/null || true
grep -E "^(STRESS_|BLK64_)" "$WORK/4g.log" || cat "$WORK/4g.log"
