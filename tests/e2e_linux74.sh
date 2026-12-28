#!/usr/bin/env bash
set -euo pipefail

VMM="/tmp/blood-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
WORK="/tmp/bhv_e2e"
rm -rf "$WORK"
mkdir -p "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys" "$WORK/checkpoints/snap1"

# 1. Build tiny C guest vsock client (static) to prove real AF_VSOCK guest->host->guest I/O
cat << 'EOF' > "$WORK/vsock_client.c"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/vm_sockets.h>
int main(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = 5555;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("connect"); return 2; }
    const char *msg = "PING_FROM_LINUX_7_4\n";
    if (write(fd, msg, strlen(msg)) < 0) { perror("write"); return 3; }
    char buf[128] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) printf("VSOCK_REPLY=%s", buf);
    close(fd);
    return (n > 0) ? 0 : 4;
}
EOF
gcc -O2 -static "$WORK/vsock_client.c" -o "$WORK/initrd/bin/vsock_client"

# 2. Build busybox initramfs that tests SMP, disks, hwrng, vsock, then ticks a counter for snapshot/restore
cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount uname cat ls echo reboot grep dd head od tr sync sleep; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done
cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "=== LINUX 7.4 GUEST ONLINE ==="
uname -a
echo "CPUS=$(grep -c ^processor /proc/cpuinfo)"
echo "VDA_SERIAL=$(cat /sys/block/vda/serial 2>/dev/null || echo NONE)"
echo "VDA_RO=$(cat /sys/block/vda/ro 2>/dev/null || echo NONE)"
echo "VDB_SERIAL=$(cat /sys/block/vdb/serial 2>/dev/null || echo NONE)"
echo "VDB_RO=$(cat /sys/block/vdb/ro 2>/dev/null || echo NONE)"
echo "SEED_READ=$(dd if=/dev/vdb bs=512 count=1 2>/dev/null | head -n 1)"
printf "LINUX74_WRITE_OK\n" | dd of=/dev/vda bs=512 conv=notrunc 2>/dev/null
sync
echo "HWRNG_HEX=$(dd if=/dev/hwrng bs=8 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
/bin/vsock_client || echo "VSOCK_ERR=$?"
echo "READY_FOR_SNAPSHOT"
i=1
while true; do
  echo "TICK=$i"
  i=$((i + 1))
  sleep 1
done
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/initramfs.cpio.gz")

# 3. Prepare disks
truncate -s 4M "$WORK/state.raw"
truncate -s 1M "$WORK/seed.raw"
printf "SEED_74_OK\n" | dd of="$WORK/seed.raw" bs=512 conv=notrunc status=none

# 4. Start host Unix listener for hybrid vsock port 5555 (<vsock.sock>_5555)
python3 - "$WORK/vsock.sock_5555" << 'PYEOF' &
import os, socket, sys
p = sys.argv[1]
if os.path.exists(p): os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
s.listen(4)
s.settimeout(25)
try:
    c, _ = s.accept()
    data = c.recv(256)
    with open(p + ".got", "wb") as f: f.write(data)
    c.sendall(b"PONG_FROM_BLOOD_HOST\n")
    c.close()
except Exception as e:
    with open(p + ".err", "w") as f: f.write(str(e))
s.close()
PYEOF
VSOCK_HOST_PID=$!
sleep 0.2

# 5. Launch blood-hypervisor with Linux 7.4 + SMP + memfd + disks + rng + vsock + API + Landlock + Seccomp
"$VMM" \
  --kernel "$KERNEL" \
  --initramfs "$WORK/initramfs.cpio.gz" \
  --cpus boot=2,max=2 \
  --memory size=256M,shared=on \
  --disk path="$WORK/state.raw",readonly=off,id=cw-state,serial=CWSTATE1 \
  --disk path="$WORK/seed.raw",readonly=on,id=cw-seed,serial=CWSEED1 \
  --rng src=/dev/urandom \
  --vsock cid=42,socket="$WORK/vsock.sock",id=cw-vsock \
  --api-socket path="$WORK/api.sock" \
  --seccomp true \
  --landlock \
  --landlock-rules path="$WORK/checkpoints",access=rw \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1" \
  > "$WORK/guest.log" 2> "$WORK/vmm.log" &
VMM_PID=$!

# Wait for READY_FOR_SNAPSHOT and TICK=2
for _ in $(seq 1 100); do
  if grep -q "TICK=2" "$WORK/guest.log" 2>/dev/null; then break; fi
  sleep 0.2
done

echo "=== GUEST BOOT LOG ==="
grep -E "LINUX 7\.4|Linux \(none\)|CPUS=|VDA_|VDB_|SEED_|HWRNG_|VSOCK_|READY_FOR_SNAPSHOT|TICK=" "$WORK/guest.log" || cat "$WORK/guest.log"
echo "=== VMM CONFINEMENT LOG ==="
cat "$WORK/vmm.log"
echo "=== HOST DISK & VSOCK VERIFY ==="
echo "HOST_STATE=$(dd if="$WORK/state.raw" bs=512 count=1 2>/dev/null | head -n 1)"
echo "HOST_VSOCK_GOT=$(cat "$WORK/vsock.sock_5555.got" 2>/dev/null || echo MISSING)"

# 6. Exercise HTTP/1.1 Unix API: ping, info, negative Landlock probe, pause, sparse snapshot, shutdown
echo "=== HTTP/1.1 API & LANDLOCK & SPARSE SNAPSHOT ==="
echo "PING: $(curl -s --unix-socket "$WORK/api.sock" http://localhost/api/v1/vmm.ping)"
echo "INFO_RUN: $(curl -s --unix-socket "$WORK/api.sock" http://localhost/api/v1/vm.info)"
ADD_RESP=$(curl -s -w " HTTP=%{http_code}" --unix-socket "$WORK/api.sock" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"path":"/etc/passwd","readonly":true,"id":"probe","serial":"PROBE"}' \
  http://localhost/api/v1/vm.add-disk)
echo "LANDLOCK_PROBE: $ADD_RESP"
echo "PAUSE: HTTP=$(curl -s -o /dev/null -w "%{http_code}" --unix-socket "$WORK/api.sock" -X PUT http://localhost/api/v1/vm.pause)"
echo "INFO_PAUSED: $(curl -s --unix-socket "$WORK/api.sock" http://localhost/api/v1/vm.info)"
echo "SNAPSHOT: HTTP=$(curl -s -o /dev/null -w "%{http_code}" --unix-socket "$WORK/api.sock" -X PUT \
  -H "Content-Type: application/json" \
  -d "{\"destination_url\":\"file://$WORK/checkpoints/snap1\"}" \
  http://localhost/api/v1/vm.snapshot)"
ls -lh "$WORK/checkpoints/snap1/"
echo "SPARSE_DISK_USAGE: $(du -h "$WORK/checkpoints/snap1/memory-ranges")"
echo "SHUTDOWN: HTTP=$(curl -s -o /dev/null -w "%{http_code}" --unix-socket "$WORK/api.sock" -X PUT http://localhost/api/v1/vmm.shutdown)"
wait "$VMM_PID" || true
wait "$VSOCK_HOST_PID" || true

# 7. Restore from sparse snapshot and prove guest continues ticking!
echo "=== SNAPSHOT RESTORE TEST ==="
"$VMM" \
  --restore source_url=file://"$WORK/checkpoints/snap1" \
  --cpus boot=2,max=2 \
  --memory size=256M,shared=on \
  --api-socket path="$WORK/api_restored.sock" \
  --seccomp true \
  --landlock \
  > "$WORK/restored.log" 2> "$WORK/restored_vmm.log" &
RESTORE_PID=$!
sleep 2.5
echo "RESTORE_PING: $(curl -s --unix-socket "$WORK/api_restored.sock" http://localhost/api/v1/vmm.ping)"
curl -s -o /dev/null --unix-socket "$WORK/api_restored.sock" -X PUT http://localhost/api/v1/vmm.shutdown
wait "$RESTORE_PID" || true
echo "=== RESTORED GUEST OUTPUT ==="
cat "$WORK/restored.log"
cat "$WORK/restored_vmm.log"
echo "=== ALL E2E CHECKS COMPLETE ==="
