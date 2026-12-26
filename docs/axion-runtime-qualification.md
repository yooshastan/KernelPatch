# Axion 2.7 / 2.9 runtime qualification evidence

Experimental branch only. No boot image was generated or flashed.

## Tested build

- Commit: 3b9992889765664dd24e892be4786862b2f3926e
- CI: https://github.com/yooshastan/KernelPatch/actions/runs/51841156170
- Diagnostic artifact: 17870157796
- Raw kernel SHA256, 2.7: ee2d5b5c095a651c980546251f92b92ea2fbaf83259717ebca3bc97bebbc3fc5
- Raw kernel SHA256, 2.9: b8221c2fa4fc663c361567adfac5a39ef742795d7cea4cd5cd6eebfd86120355

Native inspection on exact raw images: dual-ABI runtime accepted both; legacy-only capability accepted 2.7 and rejected 2.9; x86-marked capability rejected both. Negative cases used local copies of the runtime with the header capability bits changed, not independently built legacy or x86 runtimes. All six outcomes matched expectations. Both original kernel hashes remained unchanged.

The linked ARM64 ELF's .setup.map measured 0xf70 bytes (3952), within the existing 0x1000 limit. A direct disassembly scan found 105 immediate B, BL and B.cond branches, none targeting outside that section. This is not a complete relocation audit (indirect branches and other PC-relative accesses remain outside that check). The _paging_init prologue uses a 0x290-byte stack frame and FP at SP+0x10, matching the existing start.c tail-return assumptions for this particular build.

## Remaining early boot differences

Both images contain zero occurrences of the current PI-map rewrite pattern and zero occurrences of its replacement. The absence of the pattern does not establish that the rewrite is needed or that bypassing it is safe.

The target 7.4 kernel has distinct early mapping and relocation symbols, and paging_init is a short wrapper calling map_mem and additional initialization routines. The older 6.1 implementation has a different prologue and layout. Both symbol sets are present, but the linked runtime has not executed on either target.

## Release decision

Keep the place-relative patching guard. Runtime header compatibility is not runtime execution compatibility. Before a boot candidate, establish the early memory-map contract, validate runtime allocation and error handling, and qualify compiler-dependent return assumptions. The existing physical allocator fallback is not evidence of a compatible physical allocation ABI.

Do not distribute the diagnostic ELF as a flashable image.
