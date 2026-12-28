# blood-hypervisor

A KVM microVM hypervisor written in [Blood](https://github.com/anomalyco/blood) (`x86_64` Linux), targeting direct PVH Linux kernel boot (verified on Linux 7.4.0), Virtio-MMIO devices, sub-millisecond CoW snapshot restore, and strict Landlock + per-thread Seccomp-BPF confinement.

## Highlights

- **Direct PVH ELF64 Linux boot** (`src/pvh.blood`) with ACPI `HW_REDUCED_ACPI`, MADT, and DSDT (`COM1` `PNP0501` + `LNRO0005` Virtio-MMIO) (`src/acpi.blood`)
- **Multi-vCPU SMP & >3 GiB split-slot RAM** (`src/main.blood`, `src/mem.blood`)
- **Pure-Blood Multi-Queue `virtio-blk`** (`VIRTIO_BLK_F_MQ`, `VIRTIO_RING_F_INDIRECT_DESC`, `VIRTIO_RING_F_EVENT_IDX`, `KVM_IOEVENTFD` + `KVM_IRQFD`, raw-syscall `io_uring` batched writes + `PROT_READ` `mmap` reads) (`src/virtio_blk.blood`)
- **Live `virtio-fs`** vhost-user client (`GET_FEATURES`, `SET_OWNER`, `SET_MEM_TABLE` via `SCM_RIGHTS`, `SET_VRING_*` + `ioeventfd`/`irqfd`) verified with `virtiofsd 1.14.0` (`src/virtio_fs.blood`)
- **Hybrid `virtio-vsock`**, **`virtio-rng`**, and **16550A serial console** (`src/virtio_vsock.blood`, `src/virtio_rng.blood`, `src/serial.blood`)
- **HTTP/1.1 Unix Control API** (`vmm.ping`, `vm.info`, `vm.pause`, `vm.resume`, `vm.snapshot`, `vm.restore`, `vm.add-disk`, `vm.shutdown`, `vmm.shutdown`) with HTTP/1.1 keep-alive (`src/api.blood`)
- **Fast Snapshots & CoW Restore** (`c_shim/snapshot_sec.c`):
  - Full `BHV4` vCPU state (`REGS`, `SREGS`, `XSAVE`, `XCRS`, `MP_STATE`, `LAPIC`, `VCPU_EVENTS`, `CPUID2`, 19 x86_64/KVM MSRs, and virtio queue state)
  - Incremental `KVM_GET_DIRTY_LOG` snapshots + O(1) `FICLONE` reflink support
  - Cold-process CoW `--restore`, `--zygote <socket>` fresh-PID `fork()` restore, and `--prewarm-restore` in-place `MAP_FIXED` restore
- **Defense-in-Depth Confinement**:
  - Landlock ABI v1+ filesystem confinement
  - Process-wide default-deny `SECCOMP_RET_KILL_PROCESS` allowlist
  - Per-thread vCPU Seccomp-BPF filtering `SYS_ioctl` strictly to KVM runtime commands
  - Per-thread `virtio-blk` worker 15-syscall Seccomp-BPF allowlist
  - `MADV_DONTDUMP` on guest RAM + `PR_SET_SPECULATION_CTRL`

## Benchmarks (Linux 7.4.0, 2 vCPU, 256 MiB RAM, Nested KVM)

Measured head-to-head against Cloud Hypervisor `v55.0.0` on the same kernel and guest workloads:

| Metric | `blood-hypervisor` | `cloud-hypervisor v55.0.0` |
|---|---|---|
| Stripped binary size | **`546 KiB`** | `6.4 MiB` (`12.1×` smaller) |
| Pre-warmed `MAP_FIXED` `vm.restore` | **`78 µs` min / `96 µs` med** | `15,136 µs` cold (`158×` faster) |
| `--zygote` fresh-PID CoW restore | **`361 µs` min / `425 µs` med** | `15,136 µs` cold (`35.6×` faster) |
| Cold-process `execve` CoW `--restore` | **`744 µs` min / `792 µs` med** | `13,836 µs` min / `15,136 µs` med (`19.1×` faster) |
| Incremental `KVM_GET_DIRTY_LOG` pause+snapshot (ext4) | **`0.31 ms` min / `0.36 ms` med** | `15.14 ms` full dump (`42×` faster) |
| Initial full pause+sparse snapshot (ext4, 30 MiB dirty) | **`11.33 ms`** | `15.14 ms` |
| 128 MiB direct `virtio-blk` write (`/dev/shm` / ext4) | **`4,267 MB/s`** / **`3,200 MB/s`** | `3,200 MB/s` / `2,560 MB/s` |
| 128 MiB direct `virtio-blk` read (`/dev/shm` / ext4) | **`6,400 MB/s`** / **`6,400 MB/s`** | `6,400 MB/s` / `4,267 MB/s` |

## Build & Test

Requires Blood (`anomalyco/blood` v0.0.25+) and Linux with `/dev/kvm`:

```sh
blood test
blood build --release -o /tmp/blood-hypervisor
```

### Fuzzing & Verification Suites

- **Blood-native ASan/UBSan fuzzer** (`src/fuzz_blood.blood`):
  ```sh
  blood build --release --asan -o /tmp/bhv-asan && /tmp/bhv-asan --fuzz-self
  blood build --release --ubsan -o /tmp/bhv-ubsan && /tmp/bhv-ubsan --fuzz-self
  ```
- **C-shim `libFuzzer` + ASan + UBSan** (`fuzz/fuzz_c_shim.c`, `fuzz/fuzz_parsers_and_vhost.c`)
- **Adversarial PVH microkernels** (`fuzz/adversarial_guest.c`, `fuzz/toctou_guest.c`)
- **Golden differential, SHA-256 integrity, 100× soak & mid-I/O chaos suites** (`tests/golden_parity.sh`, `fuzz/soak_and_integrity.sh`, `fuzz/mid_io_chaos.sh`)

## Bloodlang Upstream Patch

[`blood-lang-pr.patch`](./blood-lang-pr.patch) and [`BLOOD_PR.md`](./BLOOD_PR.md) contain a self-hosted patch against `anomalyco/blood` adding `shareable service std.Unsafe` across `std.sys.Thread.spawn` and `Ptr`/`MutPtr` atomic operations (`u16`/`u32`/`u64`) to further shrink `c_shim/`.

## License

[MIT](./LICENSE)
