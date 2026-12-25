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
/* In this mode memblock_virt_alloc_relo denotes a data symbol, not a function. */
#define KP_MAP_LINEAR_FROM_MEMSTART (1ull << 33)

static inline int kp_reserve_dispatch(uint64_t map_flags, uintptr_t address,
                                      uint64_t base, uint64_t size)
{
    if (map_flags & KP_MAP_RESERVE_ABI_MODERN)
        return kp_reserve_modern((kp_reserve_modern_fn)address, base, size);
    return kp_reserve_legacy((kp_reserve_legacy_fn)address, base, size);
}


/*
 * Experimental 39-bit / 4 KiB direct-map arithmetic. The memory base must
 * come from the initialized kernel value, not from an allocation probe.
 * Keep this separate from the reservation ABI: neither implies the other.
 * Returns 0 for unsupported geometries; the caller must not dereference
 * any resulting address on failure.
 */
static inline int kp_direct_map_offset39(uint64_t va_bits, uint64_t page_shift,
                                         uint64_t memstart, uint64_t *offset)
{
    if (!offset || va_bits != 39 || page_shift != 12)
        return 0;
    if (memstart >= (1ull << 48) || (memstart & ((1ull << 30) - 1)))
        return 0;
    *offset = 0xffffff8000000000ull - memstart;
    return 1;
}

#endif
