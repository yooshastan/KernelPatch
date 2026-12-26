/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "kpm_layout.h"

int main(void)
{
    struct kp_layout p = {0}, old;
    unsigned long long off = 99;
    assert(kp_layout_classify(0) == -1);
    assert(kp_layout_classify(7) == -1);
    assert(kp_layout_classify(6) == KP_LAYOUT_RX);
    assert(kp_layout_classify(2) == KP_LAYOUT_R);
    assert(kp_layout_classify(3) == KP_LAYOUT_RW);
    assert(!kp_layout_add(&p, KP_LAYOUT_RX, 4097, 16, &off) && off == 0);
    assert(!kp_layout_add(&p, KP_LAYOUT_R, 33, 64, &off) && off == 8192);
    assert(!kp_layout_add(&p, KP_LAYOUT_RW, 17, 8, &off) && off == 12288);
    old = p; off = 99;
    assert(kp_layout_add(&p, KP_LAYOUT_RX, 1, 1, &off));
    assert(kp_layout_add(&p, KP_LAYOUT_RW, 1, 3, &off));
    assert(kp_layout_add(&p, KP_LAYOUT_RW, 1, 8192, &off));
    assert(kp_layout_add(&p, KP_LAYOUT_RW, ~0ULL, 1, &off));
    assert(off == 99 && !memcmp(&p, &old, sizeof(p)));
    assert(!kp_layout_finish(&p));
    assert(p.rx_end == 8192 && p.ro_end == 12288 && p.cursor == 16384);
    assert(kp_layout_finish(&p));
    assert(kp_layout_add(&p, KP_LAYOUT_RW, 1, 1, &off));
    p = (struct kp_layout){0};
    assert(!kp_layout_add(&p, KP_LAYOUT_RW, KP_LAYOUT_LIMIT, 1, &off));
    assert(kp_layout_add(&p, KP_LAYOUT_RW, 1, 1, &off));
    assert(!kp_layout_finish(&p) && p.rx_end == 0 && p.ro_end == 0);
    p = (struct kp_layout){0};
    assert(!kp_layout_finish(&p) && p.cursor == 0);
    for (unsigned int n = 0; n < 20000; n++) {
        unsigned long long a = (n * 137ULL) % 19000;
        unsigned long long b = (n * 313ULL) % 15000;
        unsigned long long c = (n * 619ULL) % 25000;
        unsigned long long x, y, z;
        p = (struct kp_layout){0};
        assert(!kp_layout_add(&p, KP_LAYOUT_RX, a, 1ULL << (n % 13), &x));
        assert(!kp_layout_add(&p, KP_LAYOUT_R, b, 64, &y));
        assert(!kp_layout_add(&p, KP_LAYOUT_RW, c, 16, &z));
        assert(!kp_layout_finish(&p));
        assert(x + a <= p.rx_end && y >= p.rx_end && y + b <= p.ro_end);
        assert(z >= p.ro_end && z + c <= p.cursor);
        assert(!(p.rx_end % 4096) && !(p.ro_end % 4096) && !(p.cursor % 4096));
    }
    puts("PASS: permission classes, W+X rejection, bounds, transactional failure, 20000 layouts");
    return 0;
}
