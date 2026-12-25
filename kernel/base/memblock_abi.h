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

#endif
