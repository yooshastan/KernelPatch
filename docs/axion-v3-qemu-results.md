# Axion Linux 7.4 — V3 virtual qualification

## Scope

Tested runtime commit: `b82111ce46e2f686abc57e2adc2b891e6444df7f`.
CI run: [51874911911](https://github.com/yooshastan/KernelPatch/actions/runs/51874911911).
QEMU 10.2.2, ARM64 virt, TCG, CPU max, GICv3, 2 GiB RAM, minimal initramfs.
KVM disabled in the guest. No Pixel-specific drivers or Android framework tested.
Artifact hashes in the test report match the V3 package:
- kptools: f414ed77968dfabc1f27180294b4de298fc43974da37b78642385a6093fc83db
- kpimg.elf: 21306d66444947cd4bdad4395521f4fb61e0422305441435a5c39eeaea9afff4

## Results

| Configuration | Control | Patched | Control W+X pages | Patched W+X pages |
|---|---|---|---:|---:|
| 1 CPU, nokaslr | PASS | PASS | 0 | 1301 |
| 4 CPUs, nokaslr | PASS | PASS | 0 | 1301 |
| 4 CPUs, KASLR | PASS | PASS | 0 | 1301 |

All six guests reached the minimal PID 1 and powered down with exit 0.
All three patched guests logged the BTF validation marker, resolve_struct
success, supercall installation, Android user initialization, and the
post-kernel-init event. Actual root authentication was not exercised.
The default host patch guard rejected generation without opt-in.
The patched randomized kernel VA was ffffffe69c400000 versus
ffffffc080000000 in the nonrandomized runs.

## Memory permission blocker

All patched runs logged an insecure W+X mapping and
"Checked W+X mappings: FAILED, 1301 W+X pages found, 0 non-UXN pages found".
All controls logged a clean W+X check. The existing lab's success criteria
only establish boot liveness, not secure mapping acceptance.

The first reported W+X address in the randomized run was ffffffe71baa2000,
immediately following the page-aligned end of KP text. Source review of
prot_myself() in kernel/base/start.c shows intentionally RWX hook storage,
ROX allocator storage left writable, and no explicit permission treatment
of alignment gaps between text/data/extra. From the logged ranges, the
1 MiB hook pool plus 4 MiB ROX pool account for 1280 4 KiB pages; the
13-page text/data gap and 8-page data/extra gap account for another 21.
This exactly explains the count numerically, but is not a per-page
permission dump; effective S1PIE permissions and individual mappings
still require independent verification.

Do not treat this boot result as release qualification. A future security
acceptance run must distinguish boot success from the W+X result, preserve
the kernel permission audit, and test matched controls. Review allocator
metadata and executable storage lifetimes before changing permissions;
a blanket PTE change could break runtime operation.

## Remaining physical blocker

The unmodified November 26 beta panics in p9221_charger_probe on the Pixel
8a. The exact driver source and a rebuilt driver are still needed. This
failure is independent of the V3 virtual result. Keep the verified
Axion 2.7 rollback available. No physical rooted image is qualified.
