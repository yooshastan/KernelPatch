/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include "hook.h"

#include <stdint.h>
#ifndef CONFIG_X86_64
#include <kp_hook_slot.h>
#include <axion_kpm_pool.h>
#include <cache.h>
int kp_axion_hook_protect(unsigned int slot, enum kp_image_prot prot);
static int split_pool;
#endif

static uint64_t mem_region_start = 0;
static uint64_t mem_region_end = 0;

typedef struct
{
    int using;
    enum hook_type type;
    uintptr_t addr;
    // must align 8
    union
    {
        hook_t inl;
        hook_chain_t inl_chain;
        fp_hook_chain_t fp_chain;
    } chain __attribute__((aligned(8)));
} hook_mem_warp_t __attribute__((aligned(16)));

#ifndef CONFIG_X86_64
_Static_assert(sizeof(hook_mem_warp_t) <= KP_HOOK_SLOT_BYTES, "metadata page too small");
_Static_assert(sizeof(((hook_t *)0)->relo_insts) <= KP_HOOK_SLOT_TRANSIT, "relocation overlaps transit");
_Static_assert(KP_HOOK_SLOT_TRANSIT + sizeof(((hook_chain_t *)0)->transit) <= KP_HOOK_SLOT_BYTES,
               "inline transit exceeds code page");
_Static_assert(KP_HOOK_SLOT_TRANSIT + sizeof(((fp_hook_chain_t *)0)->transit) <= KP_HOOK_SLOT_BYTES,
               "fp transit exceeds code page");

int hook_mem_add_split(uint64_t start, int32_t size)
{
    if ((start & (KP_HOOK_SLOT_BYTES - 1)) || size != KP_HOOK_SLOT_POOL_BYTES)
        return -1;
    split_pool = 1;
    mem_region_start = start;
    mem_region_end = start + size / 2;
    for (uint64_t va = start; va < mem_region_end; va += 8)
        *(uint64_t *)va = 0;
    return 0;
}

static int split_index(const void *object)
{
    uint64_t addr = (uint64_t)object;
    unsigned long off = local_offsetof(hook_mem_warp_t, chain);
    if (!split_pool || addr < mem_region_start + off || addr >= mem_region_end ||
        (addr - mem_region_start - off) % KP_HOOK_SLOT_BYTES)
        return -1;
    return (addr - mem_region_start - off) / KP_HOOK_SLOT_BYTES;
}

uint64_t hook_mem_code_addr(void *object, unsigned int offset, uint64_t legacy)
{
    if (!split_pool) return legacy;
    int index = split_index(object);
    unsigned int d, c;
    if (index < 0 || kp_hook_slot_offsets(index, &d, &c) ||
        (offset != KP_HOOK_SLOT_RELO && offset != KP_HOOK_SLOT_TRANSIT)) return 0;
    return mem_region_start + c + offset;
}

static void copy_words(uint32_t *dest, const uint32_t *src, unsigned int count)
{
    for (unsigned int i = 0; i < count; i++) dest[i] = src[i];
}

int hook_mem_publish(void *object)
{
    if (!split_pool) return 0;
    int index = split_index(object);
    unsigned int d, c;
    if (index < 0 || kp_hook_slot_offsets(index, &d, &c)) return -1;
    hook_mem_warp_t *wrap = (void *)(mem_region_start + d);
    if (__atomic_load_n(&wrap->using, __ATOMIC_ACQUIRE) != KP_HOOK_SLOT_STAGING)
        return -1;
    uint32_t *code = (void *)(mem_region_start + c);
    uint32_t *transit = (void *)((uint64_t)code + KP_HOOK_SLOT_TRANSIT);
    if (wrap->type != INLINE && wrap->type != INLINE_CHAIN &&
        wrap->type != FUNCTION_POINTER_CHAIN) return -1;
    if (kp_axion_hook_protect(index, KP_IMAGE_RW_NX)) return -1;
    for (unsigned int i = 0; i < KP_HOOK_SLOT_BYTES / 4; i++) code[i] = ARM64_NOP;
    if (wrap->type == INLINE)
        copy_words(code, wrap->chain.inl.relo_insts, RELOCATE_INST_NUM);
    else if (wrap->type == INLINE_CHAIN) {
        copy_words(code, wrap->chain.inl_chain.hook.relo_insts, RELOCATE_INST_NUM);
        copy_words(transit, wrap->chain.inl_chain.transit, TRANSIT_INST_NUM);
    } else
        copy_words(transit, wrap->chain.fp_chain.transit, TRANSIT_INST_NUM);
    if (kp_axion_hook_protect(index, KP_IMAGE_R_NX)) return -1;
    __flush_dcache_area(code, KP_HOOK_SLOT_BYTES);
    flush_icache_all();
    if (kp_axion_hook_protect(index, KP_IMAGE_RX)) return -1;
    __atomic_store_n(&wrap->using, KP_HOOK_SLOT_LIVE, __ATOMIC_RELEASE);
    return 0;
}
#endif

static unsigned long hook_mem_stride(void)
{
#ifndef CONFIG_X86_64
    if (split_pool) return KP_HOOK_SLOT_BYTES;
#endif
    return sizeof(hook_mem_warp_t);
}

int hook_mem_add(uint64_t start, int32_t size)
{
#ifndef CONFIG_X86_64
    split_pool = 0;
#endif
    for (uint64_t i = start; i < start + size; i += 8) {
        *(uint64_t *)i = 0;
    }
    mem_region_start = start;
    mem_region_end = start + size;
    return 0;
}

void *hook_mem_zalloc(uintptr_t origin_addr, enum hook_type type)
{
    uint64_t start = mem_region_start;
    for (uint64_t addr = start; addr + hook_mem_stride() <= mem_region_end; addr += hook_mem_stride()) {
        hook_mem_warp_t *wrap = (hook_mem_warp_t *)addr;
#ifndef CONFIG_X86_64
        if (split_pool) {
            int free = KP_HOOK_SLOT_FREE;
            if (!__atomic_compare_exchange_n(&wrap->using, &free, KP_HOOK_SLOT_STAGING,
                                              0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
        } else
#endif
        {
            if (wrap->using) continue;
            wrap->using = 1;
        }
        wrap->addr = origin_addr;
        wrap->type = type;

        for (uintptr_t i = (uintptr_t)&wrap->chain; i < (uintptr_t)&wrap->chain + sizeof(wrap->chain); i += 8) {
            *(uint64_t *)i = 0;
        }

        // todo: assert
        if (((uintptr_t)&wrap->chain) & 0b111) {
            return 0;
        }
        return &wrap->chain;
    }
    return 0;
}

void hook_mem_free(void *hook_mem)
{
    hook_mem_warp_t *warp = local_container_of(hook_mem, hook_mem_warp_t, chain);
#ifndef CONFIG_X86_64
    if (split_pool) {
        /* No reuse until arbitrary hook callers are proven quiescent. */
        __atomic_store_n(&warp->using, KP_HOOK_SLOT_RETIRED, __ATOMIC_RELEASE);
        return;
    }
#endif
    warp->using = 0;
}

void *hook_get_mem_from_origin(uint64_t origin_addr)
{
    uint64_t start = mem_region_start;

    for (uint64_t addr = start; addr + hook_mem_stride() <= mem_region_end; addr += hook_mem_stride()) {
        hook_mem_warp_t *wrap = (hook_mem_warp_t *)addr;
        int active = wrap->using;
#ifndef CONFIG_X86_64
        if (split_pool)
            active = __atomic_load_n(&wrap->using, __ATOMIC_ACQUIRE) == KP_HOOK_SLOT_LIVE;
#endif
        if (active && wrap->addr == origin_addr) {
            return &wrap->chain;
        }
    }
    return 0;
}
