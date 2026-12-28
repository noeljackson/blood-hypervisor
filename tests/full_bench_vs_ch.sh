#!/usr/bin/env bash
set -euo pipefail

BHV="/tmp/blood-hypervisor"
CH="/workspace/blood-hypervisor/.test-artifacts/cloud-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
WORK="/tmp/bhv_fullbench"
rm -rf "$WORK"
mkdir -p "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys" "$WORK/snap_bhv" "$WORK/snap_ch"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo reboot dd sync sleep grep cat; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done

# 1. Cold-boot initramfs
cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
echo "BOOT_DONE"
sleep 30
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/boot_initrd.cpio.gz")

# 2. Disk benchmark initramfs (writes 4 MiB to /dev/vda with fsync and prints elapsed ms)
cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
t0=$(cat /proc/uptime | cut -d' ' -f1)
dd if=/dev/zero of=/dev/vda bs=64k count=64 conv=fsync 2>/dev/null
t1=$(cat /proc/uptime | cut -d' ' -f1)
echo "DISK_BENCH t0=$t0 t1=$t1"
sleep 30
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/disk_initrd.cpio.gz")

echo "=== 1. BINARY SIZE ==="
echo "blood-hypervisor: $(stat -c%s "$BHV") bytes ($(du -h "$BHV" | cut -f1))"
echo "cloud-hypervisor: $(stat -c%s "$CH") bytes ($(du -h "$CH" | cut -f1))"

echo "=== 2. COLD BOOT TO /init (Linux 7.4.0, 2 vCPU, 256M shared=off, 5 runs) ==="
bench_boot() {
  local name="$1"; local bin="$2"
  local times=()
  for run in 1 2 3 4 5; do
    rm -f /tmp/fb.log /tmp/fb.sock
    local t0=$(date +%s%N)
    if [ "$name" = "blood-hypervisor" ]; then
      "$bin" --kernel "$KERNEL" --initramfs "$WORK/boot_initrd.cpio.gz" \
        --cpus boot=2,max=2 --memory size=256M,shared=off \
        --api-socket path=/tmp/fb.sock \
        --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" > /tmp/fb.log 2>/dev/null &
    else
      "$bin" --kernel "$KERNEL" --initramfs "$WORK/boot_initrd.cpio.gz" \
        --cpus boot=2,max=2 --memory size=256M,shared=off \
        --api-socket path=/tmp/fb.sock \
        --serial file=/tmp/fb.log --console off --seccomp false \
        --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" 2>/dev/null &
    fi
    local pid=$!
    for _ in $(seq 1 400); do
      if grep -q "BOOT_DONE" /tmp/fb.log 2>/dev/null; then
        local t1=$(date +%s%N)
        times+=("$(( (t1 - t0) / 1000000 ))")
        break
      fi
      sleep 0.005
    done
    if [ "$run" = "5" ]; then
      local rss=$(grep -i VmRSS /proc/$pid/status 2>/dev/null | awk '{print $2 " " $3}' || echo "N/A")
      echo "$name idle_rss: $rss"
    fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  echo "$name boot_to_init_ms: ${times[*]}"
}
bench_boot "blood-hypervisor" "$BHV"
bench_boot "cloud-hypervisor" "$CH"

echo "=== 3. PAUSE + SPARSE SNAPSHOT + COW RESTORE (2 vCPU, 256M shared=on) ==="
bench_snap() {
  local name="$1"; local bin="$2"; local sdir="$3"
  rm -rf "$sdir" /tmp/sn.sock /tmp/rs.sock /tmp/sn.log
  mkdir -p "$sdir"
  if [ "$name" = "blood-hypervisor" ]; then
    "$bin" --kernel "$KERNEL" --initramfs "$WORK/boot_initrd.cpio.gz" \
      --cpus boot=2,max=2 --memory size=256M,shared=on \
      --api-socket path=/tmp/sn.sock \
      --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" > /tmp/sn.log 2>/dev/null &
  else
    "$bin" --kernel "$KERNEL" --initramfs "$WORK/boot_initrd.cpio.gz" \
      --cpus boot=2,max=2 --memory size=256M,shared=on \
      --api-socket path=/tmp/sn.sock \
      --serial file=/tmp/sn.log --console off --seccomp false \
      --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" 2>/dev/null &
  fi
  local pid=$!
  for _ in $(seq 1 400); do
    if grep -q "BOOT_DONE" /tmp/sn.log 2>/dev/null; then break; fi
    sleep 0.01
  done
  local t0=$(date +%s%N)
  curl -sf --unix-socket /tmp/sn.sock -X PUT http://localhost/api/v1/vm.pause >/dev/null
  curl -sf --unix-socket /tmp/sn.sock -X PUT -H "Content-Type: application/json" \
    -d "{\"destination_url\":\"file://$sdir\"}" http://localhost/api/v1/vm.snapshot >/dev/null
  local t1=$(date +%s%N)
  local snap_ms=$(( (t1 - t0) / 1000000 ))
  local snap_sz=$(du -sh "$sdir" | cut -f1)
  curl -sf --unix-socket /tmp/sn.sock -X PUT http://localhost/api/v1/vmm.shutdown >/dev/null || true
  wait "$pid" 2>/dev/null || true

  local rtimes=()
  for run in 1 2 3; do
    rm -f /tmp/rs.sock
    local rt0=$(date +%s%N)
    if [ "$name" = "blood-hypervisor" ]; then
      "$bin" --restore source_url="file://$sdir" --cpus boot=2,max=2 --memory size=256M,shared=off \
        --api-socket path=/tmp/rs.sock >/dev/null 2>&1 &
    else
      "$bin" --restore source_url="file://$sdir" --api-socket path=/tmp/rs.sock --seccomp false >/dev/null 2>&1 &
    fi
    local rpid=$!
    for _ in $(seq 1 500); do
      if curl -sf --unix-socket /tmp/rs.sock http://localhost/api/v1/vmm.ping >/dev/null 2>&1; then
        local rt1=$(date +%s%N)
        rtimes+=("$(( (rt1 - rt0) / 1000000 ))")
        break
      fi
      sleep 0.001
    done
    kill "$rpid" 2>/dev/null || true
    wait "$rpid" 2>/dev/null || true
  done
  echo "$name pause+snapshot_ms=$snap_ms sparse_size=$snap_sz restore_ms=(${rtimes[*]})"
}
bench_snap "blood-hypervisor" "$BHV" "$WORK/snap_bhv"
bench_snap "cloud-hypervisor" "$CH" "$WORK/snap_ch"

echo "=== 4. VIRTIO-BLK 4 MiB WRITE+FSYNC ==="
bench_disk() {
  local name="$1"; local bin="$2"
  rm -f "$WORK/disk.raw" /tmp/dk.log
  truncate -s 8M "$WORK/disk.raw"
  if [ "$name" = "blood-hypervisor" ]; then
    "$bin" --kernel "$KERNEL" --initramfs "$WORK/disk_initrd.cpio.gz" \
      --cpus boot=2,max=2 --memory size=256M,shared=off \
      --disk path="$WORK/disk.raw",readonly=off,id=d0,serial=D0 \
      --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" > /tmp/dk.log 2>/dev/null &
  else
    "$bin" --kernel "$KERNEL" --initramfs "$WORK/disk_initrd.cpio.gz" \
      --cpus boot=2,max=2 --memory size=256M,shared=off \
      --disk path="$WORK/disk.raw",readonly=off,id=d0,serial=D0 \
      --serial file=/tmp/dk.log --console off --seccomp false \
      --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" 2>/dev/null &
  fi
  local pid=$!
  for _ in $(seq 1 500); do
    if grep -q "DISK_BENCH" /tmp/dk.log 2>/dev/null; then break; fi
    sleep 0.01
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  echo "$name: $(grep 'DISK_BENCH' /tmp/dk.log 2>/dev/null || echo 'TIMEOUT/NO_VDA')"
}
bench_disk "blood-hypervisor" "$BHV"
bench_disk "cloud-hypervisor" "$CH"
