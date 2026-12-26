# Axion 2.9 compatibility — V9.1 checkpoint

## Scope

The target remains the original December Axion 2.9 kernel on Pixel 8a (Akita), not a replacement distribution kernel. The rebuilt kernel is an isolated, unpatched diagnostic control only. Do not flash it or distribute it as a device-compatible build.

## Evidence

- KernelPatch runtime baseline: `f06338f4584fde1346fcf9a8a2e04481432e457c`; offline CI [51934894400](https://github.com/yooshastan/KernelPatch/actions/runs/51934894400) passed.
- V6.1 and V7 user-supplied qualification reports established virtual boot, basic arithmetic module execution and repeated logical module unload; they did not establish physical compatibility or memory reclamation.
- V8 diagnostic snapshots were unavailable because `CONFIG_PTDUMP_DEBUGFS` was disabled in the original image.
- V9.1 unpatched diagnostic control, source `ba0c632e864db69898485ff276d0413d208f390e`, image SHA256 `50e94bb095d49637e3f2e807208820f916f45ed644af297050c5ed68256d9de2`: QEMU exit 0, PID 1 reached, debugfs mounted, page-table data nonempty, boot W+X audit passed. User-supplied serial log also shows SELinux initialization and protected hVHE initialization. No Android policy enforcement or full device functionality was tested.
- Diagnostic build used Fedora Clang/LLD 22.1.8 rather than Android 22.0.2, with Rust-related configuration drift. Do not infer original image equivalence.

## Release gates

1. Preserve the original boot image and working rollback. Keep the experimental host patch guard enabled.
2. Require effective CFI, SELinux enforcement and kernel memory protection; initialization alone is not evidence of enforcement. Any bypass or concealment feature is outside the security-qualified candidate scope.
3. Require evidence for runtime memory permission safety, including alias uncertainty; a boot-time W+X result is insufficient.
4. Treat retained module allocation and memory exhaustion as unresolved. Failures must be explicit and must not corrupt the kernel.
5. Keep virtual and physical qualification separate. Do not label a candidate functional on Android until evidence exists for the actual supported device, ordinary operation and authorized administration with security controls intact.

## Decision

Do not pursue full Axion toolchain reproduction or unrelated certificate warnings as independent projects unless needed for a demonstrated compatibility blocker. No runtime changes, patched diagnostic image, or physical build are authorized by this evidence checkpoint. Next engineering work should prioritize security-preserving design review and non-invasive validation. This document is a status record, not a release approval.
