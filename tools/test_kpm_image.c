/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "kpm_image.h"

static struct kp_extent_pool p;
struct mock {
    enum kp_image_prot perm[KP_EXTENT_PAGES];
    unsigned int calls, fail, synced, zeroed;
};
static struct mock m;
static int protect(void *ctx, unsigned int first, unsigned int count, enum kp_image_prot prot)
{
    struct mock *m = ctx;
    assert(count && first < KP_EXTENT_PAGES && count <= KP_EXTENT_PAGES - first);
    unsigned int fail = ++m->calls == m->fail;
    for (unsigned int i = first; i < first + count; i++) {
        if (prot == KP_IMAGE_RX) assert(m->perm[i] == KP_IMAGE_R_NX && m->synced);
        if (prot == KP_IMAGE_RW_NX) assert(m->perm[i] != KP_IMAGE_RX);
        m->perm[i] = prot;
        if (fail) return -1; /* partial transition */
    }
    return 0;
}
static int zero(void *ctx, unsigned int first, unsigned int count)
{
    struct mock *m = ctx;
    for (unsigned int i = first; i < first + count; i++) assert(m->perm[i] == KP_IMAGE_RW_NX);
    if (++m->calls == m->fail) return -1;
    m->zeroed++;
    m->synced = 0;
    return 0;
}
static int sync_code(void *ctx, unsigned int first, unsigned int count)
{
    struct mock *m = ctx;
    for (unsigned int i = first; i < first + count; i++) assert(m->perm[i] == KP_IMAGE_R_NX);
    if (++m->calls == m->fail) return -1;
    m->synced = 1;
    return 0;
}
static const struct kp_image_ops ops = {protect, zero, sync_code};

int main(void)
{
    struct kp_layout l = {0}, invalid;
    unsigned long long off;
    assert(!kp_layout_add(&l, KP_LAYOUT_RX, 4097, 16, &off));
    assert(!kp_layout_add(&l, KP_LAYOUT_R, 33, 8, &off));
    assert(!kp_layout_add(&l, KP_LAYOUT_RW, 17, 8, &off));
    assert(!kp_layout_finish(&l));
    struct kp_extent_handle h = {0}, other = {0};
    invalid = l; invalid.rx_end++;
    assert(kp_image_stage(&p, &invalid, &ops, &m, &h) && !h.id);
    assert(!kp_image_stage(&p, &l, &ops, &m, &h));
    assert(kp_image_stage(&p, &l, &ops, &m, &h));
    assert(kp_image_reclaim(&p, &h, &ops, &m));
    assert(!kp_image_seal(&p, h, &l, &ops, &m));
    assert(m.perm[0] == KP_IMAGE_RX && m.perm[1] == KP_IMAGE_RX &&
           m.perm[2] == KP_IMAGE_R_NX && m.perm[3] == KP_IMAGE_RW_NX);
    assert(kp_image_seal(&p, h, &l, &ops, &m));
    assert(kp_image_reclaim(&p, &h, &ops, &m));
    assert(!kp_extent_retire(&p, h));
    assert(!kp_image_reclaim(&p, &h, &ops, &m) && !h.id && m.zeroed == 2);
    for (unsigned int fail = 1; fail <= 9; fail++) {
        memset(&p, 0, sizeof(p)); memset(&m, 0, sizeof(m));
        h = (struct kp_extent_handle){0};
        m.fail = fail;
        int rc = kp_image_stage(&p, &l, &ops, &m, &h);
        if (!rc) rc = kp_image_seal(&p, h, &l, &ops, &m);
        if (!rc) { assert(!kp_extent_retire(&p, h)); rc = kp_image_reclaim(&p, &h, &ops, &m); }
        assert(rc && kp_extent_valid(&p, h, KP_EXTENT_RETIRED));
        assert(!kp_extent_alloc(&p, h.count, 1, &other) && other.first >= h.count);
        assert(!kp_extent_retire(&p, other)); assert(!kp_extent_reclaim(&p, other));
        m.fail = 0;
        assert(!kp_image_reclaim(&p, &h, &ops, &m) && !h.id);
        assert(!kp_extent_alloc(&p, KP_EXTENT_PAGES, 1, &other));
        assert(!kp_extent_retire(&p, other)); assert(!kp_extent_reclaim(&p, other));
    }
    puts("PASS: staged RX/R/RW lifecycle, invalid states, nine injected failures, quarantine and recovery");
    return 0;
}
