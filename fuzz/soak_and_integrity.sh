#!/usr/bin/env bash
set -euo pipefail

BHV="/tmp/blood-hypervisor"
KERNEL="/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
VFS="/workspace/blood-hypervisor/.test-artifacts/virtiofsd"
WORK="/tmp/bhv_soak"
rm -rf "$WORK"
mkdir -p "$WORK/shared" "$WORK/snap" "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys" "$WORK/initrd/mnt"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo cat dd sync sleep sha256sum awk head; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done

cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
exec >/dev/ttyS0 2>&1

# 1. Multi-queue virtio-blk parallel 2x16 MiB random-data write + readback SHA-256 verification
dd if=/dev/urandom of=/tmp/s0.bin bs=1M count=16 2>/dev/null
dd if=/dev/urandom of=/tmp/s1.bin bs=1M count=16 2>/dev/null
h0=$(sha256sum /tmp/s0.bin | awk '{print $1}')
h1=$(sha256sum /tmp/s1.bin | awk '{print $1}')

dd if=/tmp/s0.bin of=/dev/vda bs=1M count=16 seek=0 oflag=direct 2>/dev/null &
p0=$!
dd if=/tmp/s1.bin of=/dev/vda bs=1M count=16 seek=16 oflag=direct 2>/dev/null &
p1=$!
wait $p0; wait $p1
sync

r0=$(dd if=/dev/vda bs=1M count=16 skip=0 iflag=direct 2>/dev/null | sha256sum | awk '{print $1}')
r1=$(dd if=/dev/vda bs=1M count=16 skip=16 iflag=direct 2>/dev/null | sha256sum | awk '{print $1}')
echo "BLK_S0_MATCH=$([ "$h0" = "$r0" ] && echo OK || echo FAIL)"
echo "BLK_S1_MATCH=$([ "$h1" = "$r1" ] && echo OK || echo FAIL)"
echo "BLK_H0=$h0"
echo "BLK_H1=$h1"

# 2. virtio-fs 4 MiB random-data write + SHA-256 verification
mount -t virtiofs cwshare /mnt
dd if=/dev/urandom of=/mnt/vfs_verify.bin bs=1M count=4 2>/dev/null
sync
hf=$(sha256sum /mnt/vfs_verify.bin | awk '{print $1}')
echo "VFS_H=$hf"
echo "INTEGRITY_DONE"
sleep 30
EOF
chmod +x "$WORK/initrd/init"
mkdir -p "$WORK/initrd/tmp"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/soak_initrd.cpio.gz")

echo "=== 1. Multi-queue virtio-blk + virtio-fs bit-exact SHA-256 integrity ==="
truncate -s 40M "$WORK/integrity.raw"
chmod +x "$VFS"
"$VFS" --socket-path "$WORK/vfs.sock" --shared-dir "$WORK/shared" --sandbox none --cache never > "$WORK/vfs.log" 2>&1 &
vfspid=$!
trap 'kill $vfspid 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do [ -S "$WORK/vfs.sock" ] && break; sleep 0.02; done

"$BHV" \
  --kernel "$KERNEL" --initramfs "$WORK/soak_initrd.cpio.gz" \
  --cpus boot=2,max=2 --memory size=256M,shared=on \
  --disk path="$WORK/integrity.raw",readonly=off,id=d0,serial=INT0,image_type=raw \
  --fs tag=cwshare,socket="$WORK/vfs.sock" \
  --serial file="$WORK/int_serial.log" --console off --seccomp true \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" > "$WORK/int_vmm.err" 2>&1 &
bhvpid=$!
for _ in $(seq 1 600); do
  if grep -q "INTEGRITY_DONE" "$WORK/int_serial.log" 2>/dev/null; then break; fi
  sleep 0.02
done
kill "$bhvpid" "$vfspid" 2>/dev/null || true
wait "$bhvpid" 2>/dev/null || true

grep -E "^(BLK_|VFS_|INTEGRITY_)" "$WORK/int_serial.log"
g_h0=$(grep "^BLK_H0=" "$WORK/int_serial.log" | cut -d= -f2 | tr -d '\r')
g_h1=$(grep "^BLK_H1=" "$WORK/int_serial.log" | cut -d= -f2 | tr -d '\r')
g_hf=$(grep "^VFS_H="  "$WORK/int_serial.log" | cut -d= -f2 | tr -d '\r')
host_h0=$(dd if="$WORK/integrity.raw" bs=1M count=16 skip=0 2>/dev/null | sha256sum | awk '{print $1}')
host_h1=$(dd if="$WORK/integrity.raw" bs=1M count=16 skip=16 2>/dev/null | sha256sum | awk '{print $1}')
host_hf=$(sha256sum "$WORK/shared/vfs_verify.bin" | awk '{print $1}')
test "$g_h0" = "$host_h0" && echo "HOST_DISK_S0_SHA256=EXACT_MATCH"
test "$g_h1" = "$host_h1" && echo "HOST_DISK_S1_SHA256=EXACT_MATCH"
test "$g_hf" = "$host_hf" && echo "HOST_VFS_SHA256=EXACT_MATCH"

echo "=== 2. 100x pause -> incremental snapshot -> resume soak + FD/RSS leak check + 25x CoW restore ==="
mkdir -p "$WORK/idle_initrd/bin"
cp /bin/busybox "$WORK/idle_initrd/bin/busybox"
for cmd in sh sleep; do ln -sf busybox "$WORK/idle_initrd/bin/$cmd"; done
printf '#!/bin/sh\nsleep 30\n' > "$WORK/idle_initrd/init"
chmod +x "$WORK/idle_initrd/init"
(cd "$WORK/idle_initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/idle_initrd.cpio.gz")
python3 - << 'PY'
import os, time, json, socket, subprocess

WORK = "/tmp/bhv_soak"
BHV = "/tmp/blood-hypervisor"
KERNEL = "/workspace/blood-hypervisor/.test-artifacts/vmlinux-7.4"
INITRD = f"{WORK}/idle_initrd.cpio.gz"
sdir = f"{WORK}/snap"
sock = f"{WORK}/soak.sock"

def api_req(sock_path, method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(sock_path)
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

def wait_ping(sock_path):
    deadline = time.perf_counter() + 2.0
    while time.perf_counter() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock_path)
            s.sendall(b"GET /api/v1/vmm.ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
            resp = s.recv(512)
            s.close()
            if b"200" in resp: return time.perf_counter()
        except Exception:
            time.sleep(0.00005)
    raise RuntimeError("timeout")

def fd_and_rss(pid):
    fds = len(os.listdir(f"/proc/{pid}/fd"))
    rss = 0
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
    return fds, rss

p = subprocess.Popen([
    BHV, "--kernel", KERNEL, "--initramfs", INITRD,
    "--cpus", "boot=2,max=2", "--memory", "size=256M,shared=on",
    "--api-socket", f"path={sock}", "--serial", "null", "--seccomp", "true",
    "--landlock", "--landlock-rules", f"path={sdir},access=rw",
    "--cmdline", "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet"
], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
wait_ping(sock)
time.sleep(0.35)

# Snapshot #1 (baseline)
api_req(sock, "PUT", "/api/v1/vm.pause")
r = api_req(sock, "PUT", "/api/v1/vm.snapshot", json.dumps({"destination_url": f"file://{sdir}"}))
assert b"204" in r, r
api_req(sock, "PUT", "/api/v1/vm.resume")
fd_start, rss_start = fd_and_rss(p.pid)

# 100 incremental cycles!
times_ms = []
for i in range(100):
    t0 = time.perf_counter()
    r1 = api_req(sock, "PUT", "/api/v1/vm.pause")
    r2 = api_req(sock, "PUT", "/api/v1/vm.snapshot", json.dumps({"destination_url": f"file://{sdir}"}))
    r3 = api_req(sock, "PUT", "/api/v1/vm.resume")
    t1 = time.perf_counter()
    assert b"204" in r1 and b"204" in r2 and b"204" in r3, (i, r1, r2, r3)
    times_ms.append((t1 - t0) * 1000)

fd_end, rss_end = fd_and_rss(p.pid)
p.kill(); p.wait()
times_ms.sort()
print(f"100x incremental pause+snap+resume: min={times_ms[0]:.2f}ms med={times_ms[50]:.2f}ms p95={times_ms[95]:.2f}ms")
print(f"FD leak check: start={fd_start} end={fd_end} (delta={fd_end - fd_start})")
print(f"RSS leak check: start={rss_start}kB end={rss_end}kB (delta={rss_end - rss_start}kB)")
assert fd_end == fd_start, f"FD LEAK: {fd_start} -> {fd_end}"
assert abs(rss_end - rss_start) < 2048, f"RSS GROWTH: {rss_start} -> {rss_end}"

# 25x cold CoW --restore
r_us = []
for _ in range(25):
    rsock = f"{WORK}/r.sock"
    if os.path.exists(rsock): os.unlink(rsock)
    t0 = time.perf_counter()
    rp = subprocess.Popen([
        BHV, "--restore", f"source_url=file://{sdir}",
        "--cpus", "boot=2,max=2", "--memory", "size=256M,shared=off",
        "--api-socket", f"path={rsock}"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t1 = wait_ping(rsock)
    r_us.append(round((t1 - t0) * 1e6))
    rp.kill(); rp.wait()
r_us.sort()
print(f"25x cold CoW --restore: min={r_us[0]} us  med={r_us[12]} us  p95={r_us[23]} us  PASS=25/25")
PY
rm -rf "$WORK"
