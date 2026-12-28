# Upstream Bloodlang PR Draft (`anomalyco/blood`)

**Local branch (in `blood-hypervisor-dev`):** `/tmp/blood-src` (`feat/shareable-unsafe-and-ptr-atomics`, commit `b78b0e3`)  
**Patch file:** [`blood-lang-pr.patch`](./blood-lang-pr.patch)  
**Status:** Self-hosted compiler built (`/tmp/blood-new`), `BLOOD_STD_STORE=0 /tmp/blood-new test std/ffi/ptr_tests.blood` passed (`7/7`). Ready for owner review before opening upstream on `anomalyco/blood`.

---

## Title
`std/ffi, check: allow shareable std.Unsafe across threads and expose Ptr/MutPtr atomics`

## Summary
Systems programs written in Blood (such as KVM microVM hypervisors with lock-free virtio/DMA rings on dedicated `std.sys.Thread.spawn` workers) currently have to drop into C shims for two reasons:
1. `std.Unsafe` is declared `pub service std.Unsafe {}` (not `shareable`), and `compiler/check/service.blood`'s `service_forwardable()` only forwarded `service_is_foreign || blood_service` (`takes_evidence()`), excluding zero-evidence `shareable service` markers. As a result, a local `ffi` package holding `std.Unsafe` cannot pass `needs { std.Unsafe }` into a `std.sys.Thread.spawn` worker closure.
2. `std.rt.atomic_*_at` is sealed to `std`, so `Ptr<T>`/`MutPtr<T>` have non-atomic `.read()`/`.write()` under `needs { std.Unsafe }` but no atomic load/store/CAS/RMW operations for shared DMA/MMIO rings.

## Changes (`+91 / -2` across 4 files)
- `std/copy.blood`: mark `std.Unsafe` as `pub shareable service std.Unsafe {}` (preserves Decision D4: only `std`, the compiler, and local packages declaring `ffi: .Some { .. }` may hold `std.Unsafe`).
- `compiler/check/service.blood`: allow any `shareable service` (including zero-evidence capability markers like `std.Unsafe`) to cross into parallel closures in `service_forwardable()`.
- `std/ffi/ptr.blood`: expose `Ptr`/`MutPtr` `atomic_load`, `atomic_store`, `atomic_cas`, and `atomic_fetch_add` for `u16`, `u32`, and `u64` gated by `needs { std.Unsafe }` + `ffi_ptr_nonnull`.
- `std/ffi/ptr_tests.blood`: add end-to-end test verifying `MutPtr.atomic_{load,store,cas,fetch_add}_u32` both on the main thread and across `std.sys.Thread.spawn` via `shareable service std.Unsafe`.

## Verification
```sh
BLOOD_STD_STORE=0 blood build --dev blood.drive.main -o /tmp/blood-new
BLOOD_STD_STORE=0 /tmp/blood-new test std/ffi/ptr_tests.blood
# ok listed=0 picked=7 executed=4 passed=7 failed=0 skipped=0 refused=0 cached=3
```
