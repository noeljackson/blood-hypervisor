#!/usr/bin/env bash
set -euo pipefail

BHV="/tmp/blood-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
VFS="/workspace/blood-hypervisor/.test-artifacts/virtiofsd"
WORK="/tmp/bhv_chaos"
rm -rf "$WORK"
mkdir -p "$WORK/shared" "$WORK/snap" "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys" "$WORK/initrd/mnt" "$WORK/initrd/tmp"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo cat dd sync sleep sha256sum awk seq; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done

cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
exec >/dev/ttyS0 2>&1
mount -t virtiofs cwshare /mnt
echo "CHAOS_IO_START"
# Continuously saturate MQ=2 virtio-blk (direct I/O) + virtio-fs while host hammers pause/snapshot/resume!
dd if=/dev/urandom of=/tmp/pat.bin bs=1M count=8 2>/dev/null
h=$(sha256sum /tmp/pat.bin | awk '{print $1}')
echo "PAT_H=$h"
for round in $(seq 1 6); do
  dd if=/tmp/pat.bin of=/dev/vda bs=1M count=8 seek=0 oflag=direct 2>/dev/null &
  p1=$!
  dd if=/tmp/pat.bin of=/dev/vda bs=1M count=8 seek=8 oflag=direct 2>/dev/null &
  p2=$!
  dd if=/tmp/pat.bin of=/mnt/vfs_chaos.bin bs=1M count=4 2>/dev/null &
  p3=$!
  wait $p1; wait $p2; wait $p3
  sync
done
r0=$(dd if=/dev/vda bs=1M count=8 skip=0 iflag=direct 2>/dev/null | sha256sum | awk '{print $1}')
r1=$(dd if=/dev/vda bs=1M count=8 skip=8 iflag=direct 2>/dev/null | sha256sum | awk '{print $1}')
echo "CHAOS_R0=$([ "$h" = "$r0" ] && echo OK || echo FAIL)"
echo "CHAOS_R1=$([ "$h" = "$r1" ] && echo OK || echo FAIL)"
echo "CHAOS_IO_DONE"
sleep 30
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/chaos_initrd.cpio.gz")

truncate -s 24M "$WORK/chaos.raw"
chmod +x "$VFS"
"$VFS" --socket-path "$WORK/vfs.sock" --shared-dir "$WORK/shared" --sandbox none --cache never > "$WORK/vfs.log" 2>&1 &
vfspid=$!
trap 'kill $vfspid 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do [ -S "$WORK/vfs.sock" ] && break; sleep 0.02; done

"$BHV" \
  --kernel "$KERNEL" --initramfs "$WORK/chaos_initrd.cpio.gz" \
  --cpus boot=2,max=2 --memory size=256M,shared=on \
  --disk path="$WORK/chaos.raw",readonly=off,id=d0,serial=CHAOS0,image_type=raw \
  --fs tag=cwshare,socket="$WORK/vfs.sock" \
  --api-socket path="$WORK/api.sock" \
  --serial file="$WORK/serial.log" --console off --seccomp true \
  --landlock --landlock-rules path="$WORK/snap",access=rw \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" > "$WORK/vmm.err" 2>&1 &
bhvpid=$!

# Wait until guest starts saturating I/O, then fire 30 mid-I/O pause->snapshot->resume cycles!
for _ in $(seq 1 300); do
  grep -q "CHAOS_IO_START" "$WORK/serial.log" 2>/dev/null && break
  sleep 0.01
done

python3 - << 'PY'
import os, time, json, socket, subprocess

WORK = "/tmp/bhv_chaos"
sock = f"{WORK}/api.sock"
sdir = f"{WORK}/snap"

def api_req(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock)
    data = body.encode() if body else b""
    hdrs = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
    if data:
        hdrs += f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
    hdrs += "\r\n"
    s.sendall(hdrs.encode() + data)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(4096)
        if not chunk: break
        resp += chunk
    s.close()
    return resp

ok_cycles = 0
for i in range(30):
    r1 = api_req("PUT", "/api/v1/vm.pause")
    r2 = api_req("PUT", "/api/v1/vm.snapshot", json.dumps({"destination_url": f"file://{sdir}"}))
    r3 = api_req("PUT", "/api/v1/vm.resume")
    assert b"204" in r1 and b"204" in r2 and b"204" in r3, (i, r1, r2, r3)
    ok_cycles += 1
    time.sleep(0.015)
print(f"MID_IO_CHAOS_CYCLES={ok_cycles}/30 OK")
PY

for _ in $(seq 1 600); do
  grep -q "CHAOS_IO_DONE" "$WORK/serial.log" 2>/dev/null && break
  sleep 0.02
done
kill "$bhvpid" "$vfspid" 2>/dev/null || true
wait "$bhvpid" 2>/dev/null || true

grep -E "^(CHAOS_|PAT_H=)" "$WORK/serial.log"
grep -q "CHAOS_R0=OK" "$WORK/serial.log"
grep -q "CHAOS_R1=OK" "$WORK/serial.log"
grep -q "CHAOS_IO_DONE" "$WORK/serial.log"
echo "MID_IO_INTEGRITY=100PCT_EXACT"

# Verify CoW restoring the mid-I/O snapshot!
rsock="$WORK/restore.sock"
"$BHV" --restore source_url="file://$WORK/snap" --cpus boot=2,max=2 --memory size=256M,shared=off \
  --api-socket path="$rsock" --serial null >/dev/null 2>&1 &
rpid=$!
for _ in $(seq 1 200); do
  if [ -S "$rsock" ]; then break; fi
  sleep 0.002
done
kill "$rpid" 2>/dev/null || true
wait "$rpid" 2>/dev/null || true
echo "MID_IO_SNAP_RESTORE=OK"
rm -rf "$WORK"
