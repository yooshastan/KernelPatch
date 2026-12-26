/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include "kpm_extent.h"

static struct kp_extent_pool p;
static struct kp_extent_handle h[128];
static uint32_t seed = 0x12345678u;
static unsigned int rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed; }

static void audit(void)
{
    unsigned int owner[KP_EXTENT_PAGES] = {0};
    for (unsigned int i = 0; i < 128; i++) {
        if (!h[i].id) continue;
        assert(kp_extent_valid(&p, h[i], KP_EXTENT_LIVE));
        for (unsigned int j = 0; j < h[i].count; j++) {
            unsigned int k = h[i].first + j;
            assert(!owner[k]); owner[k] = i + 1;
        }
    }
    for (unsigned int j = 0; j < KP_EXTENT_PAGES; j++)
        assert((p.slots[j].state == KP_EXTENT_LIVE) == !!owner[j]);
}
int main(void)
{
    struct kp_extent_handle a, b, bad;
    assert(kp_extent_alloc(&p, 0, 1, &a));
    assert(kp_extent_alloc(&p, 1025, 1, &a));
    assert(kp_extent_alloc(&p, 1, 3, &a));
    assert(kp_extent_alloc(&p, 1, 0, &a));
    assert(!kp_extent_alloc(&p, 1024, 1, &a));
    assert(kp_extent_alloc(&p, 1, 1, &b));
    assert(kp_extent_reclaim(&p, a));
    assert(!kp_extent_publish(&p, a));
    assert(kp_extent_publish(&p, a));
    assert(kp_extent_reclaim(&p, a));
    bad = a; bad.count--; assert(kp_extent_retire(&p, bad));
    bad = a; bad.first++; bad.count--; assert(kp_extent_retire(&p, bad));
    assert(!kp_extent_retire(&p, a));
    assert(kp_extent_alloc(&p, 1, 1, &b));
    assert(!kp_extent_reclaim(&p, a));
    assert(kp_extent_reclaim(&p, a));
    assert(!kp_extent_alloc(&p, 1, 1, &b));
    assert(a.id != b.id && kp_extent_publish(&p, a));
    assert(!kp_extent_retire(&p, b));
    assert(!kp_extent_reclaim(&p, b));
    puts("PASS: bounds, exhaustion, invalid/stale handles, lifecycle");
    for (unsigned int t = 0; t < 50000; t++) {
        unsigned int i = rnd() % 128;
        if (h[i].id) {
            assert(!kp_extent_retire(&p, h[i]));
            assert(!kp_extent_reclaim(&p, h[i]));
            h[i].id = 0;
        } else {
            unsigned int n = 1 + rnd() % 32, align = 1u << (rnd() % 6);
            if (!kp_extent_alloc(&p, n, align, &h[i])) {
                assert(h[i].first % align == 0 && h[i].count == n);
                assert(!kp_extent_publish(&p, h[i]));
            }
        }
        audit();
    }
    for (unsigned int i = 0; i < 128; i++) if (h[i].id) {
        assert(!kp_extent_retire(&p, h[i]));
        assert(!kp_extent_reclaim(&p, h[i]));
        h[i].id = 0;
    }
    audit();
    assert(!kp_extent_alloc(&p, 1024, 1024, &a));
    assert(!kp_extent_retire(&p, a));
    assert(!kp_extent_reclaim(&p, a));
    p.next_id = ~0ULL;
    assert(kp_extent_alloc(&p, 1, 1, &a));
    puts("PASS: 50000 deterministic operations, alignment, disjoint ownership, full reclamation, ID exhaustion");
    return 0;
}
