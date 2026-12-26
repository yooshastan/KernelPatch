/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdint.h>
#include "../kernel/base/memblock_abi.h"

static uint64_t last_base, last_size;
static int last_nid;
static unsigned int last_flags;

static int legacy(uint64_t base, uint64_t size)
{
    last_base = base;
    last_size = size;
    return -12;
}

static int modern(uint64_t base, uint64_t size, int nid, unsigned int flags)
{
    last_base = base;
    last_size = size;
    last_nid = nid;
    last_flags = flags;
    return -22;
}

int main(void)
{
    const uint64_t base = UINT64_C(0x123456789000);
    const uint64_t size = UINT64_C(0x200000);
    assert(kp_reserve_legacy(legacy, base, size) == -12);
    assert(last_base == base && last_size == size);
    last_nid = 4;
    last_flags = 255;
    assert(kp_reserve_modern(modern, base, size) == -22);
    assert(last_base == base && last_size == size);
    assert(last_nid == -1 && last_flags == 0);
    last_nid = 42;
    last_flags = 42;
    assert(kp_reserve_dispatch(2, (uintptr_t)legacy, base, size) == -12);
    assert(last_base == base && last_size == size);
    assert(last_nid == 42 && last_flags == 42);
    assert(kp_reserve_dispatch(2 | KP_MAP_RESERVE_ABI_MODERN,
                               (uintptr_t)modern, base, size) == -22);
    assert(last_base == base && last_size == size);
    assert(last_nid == -1 && last_flags == 0);
    uint64_t offset = 0;
    assert(kp_direct_map_offset39(39, 12, 0x80000000ull, &offset));
    assert(offset + 0x80000000ull == 0xffffff8000000000ull);
    assert(offset + 0x80200000ull == 0xffffff8000200000ull);
    assert(kp_direct_map_offset39(39, 12, 0x880000000ull, &offset));
    assert(offset + 0x880000000ull == 0xffffff8000000000ull);
    assert(!kp_direct_map_offset39(48, 12, 0x80000000ull, &offset));
    assert(!kp_direct_map_offset39(39, 14, 0x80000000ull, &offset));
    assert(!kp_direct_map_offset39(39, 12, 0x80001000ull, &offset));
    assert(!kp_direct_map_offset39(39, 12, 1ull << 48, &offset));
    assert(!kp_direct_map_offset39(39, 12, 0x80000000ull, 0));
    return 0;
}
