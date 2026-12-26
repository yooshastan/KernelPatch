/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "kp_hook_slot.h"
int main(void)
{
    unsigned int d = 9, c = 10;
    assert(KP_HOOK_SLOT_POOL_BYTES == 1048576);
    assert(kp_hook_slot_offsets(128, &d, &c) && d == 9 && c == 10);
    assert(kp_hook_slot_offsets(0, 0, &c));
    assert(kp_hook_slot_offsets(0, &d, &d));
    for (unsigned int i = 0; i < KP_HOOK_SLOT_COUNT; ++i) {
        assert(!kp_hook_slot_offsets(i, &d, &c));
        assert(d + KP_HOOK_SLOT_BYTES <= KP_HOOK_SLOT_POOL_BYTES / 2);
        assert(c >= KP_HOOK_SLOT_POOL_BYTES / 2);
        assert(c + KP_HOOK_SLOT_BYTES <= KP_HOOK_SLOT_POOL_BYTES);
        assert(!(d % 4096) && !(c % 4096));
        assert(c - d == KP_HOOK_SLOT_POOL_BYTES / 2);
        assert(KP_HOOK_SLOT_RELO + 36 * 4 <= KP_HOOK_SLOT_TRANSIT);
        assert(KP_HOOK_SLOT_TRANSIT + 112 * 4 <= KP_HOOK_SLOT_BYTES);
    }
    puts("PASS: 128 disjoint metadata/code page pairs, bounds and code offsets");
    return 0;
}
