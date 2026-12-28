#!/usr/bin/env bash
set -euo pipefail

BHV="/tmp/blood-hypervisor"
CH="/workspace/blood-hypervisor/.test-artifacts/cloud-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
WORK="/tmp/bhv_bench"
rm -rf "$WORK"
mkdir -p "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo reboot dd sync; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done
cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
echo "BOOT_DONE"
reboot -f
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/initramfs.cpio.gz")

bench_cold_boot() {
  local name="$1"
  local bin="$2"
  local extra_flags="$3"
  local times=()
  for run in 1 2 3 4 5; do
    local t0=$(date +%s%N)
    timeout 15 "$bin" \
      --kernel "$KERNEL" \
      --initramfs "$WORK/initramfs.cpio.gz" \
      --cpus boot=2,max=2 \
      --memory size=256M,shared=on \
      --serial null \
      --console off \
      --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" \
      $extra_flags >/dev/null 2>&1 || true
    local t1=$(date +%s%N)
    local ms=$(( (t1 - t0) / 1000000 ))
    times+=("$ms")
  done
  printf "%s cold_boot_ms: %s\n" "$name" "${times[*]}"
}

echo "=== BINARY SIZES ==="
echo "blood-hypervisor: $(stat -c%s "$BHV") bytes ($(du -h "$BHV" | cut -f1))"
echo "cloud-hypervisor: $(stat -c%s "$CH") bytes ($(du -h "$CH" | cut -f1))"
echo "=== COLD BOOT (Linux 7.4, 2 vCPUs, 256M shared=on, 5 runs) ==="
bench_cold_boot "blood-hypervisor" "$BHV" ""
bench_cold_boot "cloud-hypervisor" "$CH" "--seccomp false"
