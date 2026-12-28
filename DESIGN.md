# Blood Hypervisor (`blood-hypervisor`) — Architecture & Milestone Design

A complete rewrite of Codewire's Cloud Hypervisor surface in **Blood** (`anomalyco/blood` v0.0.25+), targeting `x86_64-unknown-linux-gnu` KVM microVMs.

## 1. Design Principles

1. **Blood-first, minimal C11 ABI shim:** All VMM orchestration, ELF/PVH loading, guest memory management, ACPI/E820 table generation, device state machines, virtqueue logic, HTTP/1.1 Unix API, CLI parsing, and snapshot serialization live in Blood. A thin, strictly allowlisted C11 shim (`c_shim/`) handles only what Blood v0.0.25 cannot express directly:
   - Variadic syscalls (`ioctl`, `fcntl`, `prctl`, `syscall` for Landlock/seccomp/memfd).
   - C11 `_Atomic` / `volatile` loads and stores on guest-RAM addresses (virtqueue `avail.idx` / `used.idx` / descriptors).
   - `pthread_kill(SIGUSR1)` vCPU kick coordination and `SCM_RIGHTS` (`sendmsg`/`recvmsg`) for `virtio-fs`.
2. **Exact Codewire CLI & HTTP API compatibility:** Drop-in compatible with `codewire-local-vmm`'s allowlisted flags (`--api-socket`, `--kernel`, `--initramfs`, `--cmdline`, `--cpus`, `--memory`, `--disk`, `--fs`, `--vsock`, `--serial`, `--console`, `--rng`, `--seccomp`, `--landlock`, `--landlock-rules`, `--restore`) and Unix-socket HTTP/1.1 endpoints (`vmm.ping`, `vmm.shutdown`, `vm.info`, `vm.shutdown`, `vm.pause`, `vm.resume`, `vm.snapshot`, `vm.add-disk`).
3. **Nested-KVM CI/dev loop:** Every milestone is verified end-to-end inside a nested-KVM Linux VM booting real Linux `vmlinux` + initramfs guests, never on the host workstation directly.

## 2. Module Layout

```text
blood-hypervisor/
├── package.blood          # Blood manifest + explicit FFI symbol allowlist
├── c_shim/
│   ├── kvm_ioctl.c        # Non-variadic KVM ioctl wrappers + memfd/mmap/SEEK_DATA
│   ├── guest_atomic.c     # C11 _Atomic acquire/release loads/stores on guest HVA
│   ├── vcpu_signal.c      # SIGUSR1 handler + pthread_kill vCPU kick
│   └── confinement.c      # seccomp-BPF install, Landlock ruleset, SCM_RIGHTS
├── src/
│   ├── main.blood         # CLI allowlist parser & VMM bootstrap
│   ├── kvm/               # @repr(C) KVM ABI structs, VM/vCPU linear handles, KVM_RUN loop
│   ├── mem/               # GuestMemoryMmap, memfd/MAP_SHARED slots, GPA->HVA bounds checks
│   ├── arch/x86_64/       # PVH ELF64 loader, hvm_start_info, E820, GDT/page tables, ACPI/MP, CPUID
│   ├── devices/
│   │   ├── serial.blood   # 16550A UART (COM1 0x3f8: null / file / tty)
│   │   ├── pci.blood      # Minimal PCI ECAM / virtio-pci transport + MSI-X / IRQ routing
│   │   ├── virtqueue.blood# Split virtqueue ring walker (via guest_atomic.c)
│   │   ├── virtio_blk.blood   # Raw virtio-blk (serial, readonly, O_DIRECT, io_uring/preadv)
│   │   ├── virtio_vsock.blood # Hybrid virtio-vsock <-> host Unix socket multiplexer
│   │   ├── virtio_fs.blood    # vhost-user-fs client (SCM_RIGHTS + shared memfd)
│   │   └── virtio_rng.blood   # virtio-rng backed by /dev/urandom
│   ├── api/               # HTTP/1.1 Unix domain socket server + JSON schemas
│   ├── snapshot/          # Pause/quiesce, sparse SEEK_DATA/SEEK_HOLE memory dump, config.json, restore
│   └── security/          # Landlock + per-thread seccomp-BPF policy builder
└── tests/                 # Unit tests + nested-KVM guest boot & lifecycle integration suite
```

## 3. Milestones

- **M0 — Nested-KVM Dev Environment & Repo Bootstrap:** Provision nested-KVM Linux VM with `blood` v0.0.25, `clang`, `vmlinux` + busybox/codewire initramfs test artifacts; port the `/dev/kvm` real-mode spike as `blood test` smoke check.
- **M1 — Boot Real Linux `vmlinux` (PVH + Serial + 1 vCPU):** `KVM_CREATE_IRQCHIP`, `KVM_CREATE_PIT2`, `KVM_SET_CPUID2`, PVH ELF64 loader (`hvm_start_info`, E820, cmdline, initramfs), 16550A serial UART (`0x3f8`), reaching Linux `/init` shell output cleanly.
- **M2 — Multi-vCPU SMP + ACPI/MP Tables + `virtio-pci` Transport:** MADT/XSDT/RSDP/FADT ACPI tables, AP startup (`--cpus boot=N,max=N`), PCI config space + MSI-X/IOAPIC interrupts, split virtqueue engine over `guest_atomic.c`.
- **M3 — `virtio-blk` & `virtio-rng`:** Multi-disk raw `virtio-blk` (matching Codewire's serials, `readonly`, `direct=on|off`, `lock_granularity=full`, `io_uring`/thread-pool I/O) and `virtio-rng` (`/dev/urandom`).
- **M4 — Hybrid `virtio-vsock` + `virtio-fs`:** Full hybrid vsock multiplexer (host Unix socket `CONNECT <port>\n` / `OK <port>\n` protocol, credit flow control, concurrent streams) and vhost-user `virtio-fs` for direct shares.
- **M5 — HTTP/1.1 Unix Control API + Pause/Resume + Sparse Snapshot/Restore:** `vmm.ping`, `vmm.shutdown`, `vm.info`, `vm.shutdown`, `vm.pause`, `vm.resume`, `vm.snapshot` (sparse `memfd` `SEEK_DATA`/`SEEK_HOLE` + full KVM vCPU/irqchip/virtio state), `--restore`, and `vm.add-disk` (including negative Landlock probe behavior).
- **M6 — Security Confinement (`--seccomp true`, `--landlock`, `--landlock-rules`):** Audit Blood runtime syscalls, enforce per-thread seccomp-BPF allowlists and Landlock rulesets, verify against Codewire's `codewire-local-vmm-smoke` confinement checks.
- **M7 — AMD SEV-SNP (Phase 2):** `--platform vm_type=sev_snp`, `--igvm`, `--fw-cfg-config`, `--host-data`, `guest_memfd`, `KVM_MEMORY_ENCRYPT_OP` launch measurement parity.
