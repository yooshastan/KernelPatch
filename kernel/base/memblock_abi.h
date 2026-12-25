/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_MEMBLOCK_ABI_H
#define KP_MEMBLOCK_ABI_H

#include <stdint.h>

/*
 * Pure call adapters, intentionally independent of preset storage.
 * The caller must establish which prototype actually exists before use.
 * The four-argument form follows Linux's memblock_reserve inline wrapper.
 */
typedef int (*kp_reserve_legacy_fn)(uint64_t, uint64_t);
typedef int (*kp_reserve_modern_fn)(uint64_t, uint64_t, int, unsigned int);

static inline int kp_reserve_legacy(kp_reserve_legacy_fn fn, uint64_t base, uint64_t size)
{
    return fn(base, size);
}

static inline int kp_reserve_modern(kp_reserve_modern_fn fn, uint64_t base, uint64_t size)
{
    return fn(base, size, -1, 0);
}


/*
 * Reserved high bit of map_symbol.memblock_virt_alloc_type. Zero preserves
 * the legacy two-argument dispatch and the existing serialized layout.
 * The offline-only host parser must NOT set this bit until a matched
 * runtime/preset capability and the exact BTF prototype are validated.
 */
#define KP_MAP_RESERVE_ABI_MODERN (1ull << 32)

static inline int kp_reserve_dispatch(uint64_t map_flags, uintptr_t address,
                                      uint64_t base, uint64_t size)
{
    if (map_flags & KP_MAP_RESERVE_ABI_MODERN)
        return kp_reserve_modern((kp_reserve_modern_fn)address, base, size);
    return kp_reserve_legacy((kp_reserve_legacy_fn)address, base, size);
}

#endif
