/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_KPM_EXTENT_H
#define KP_KPM_EXTENT_H

/* Experimental 4 KiB / 4 MiB pool bookkeeping. Keep this object in RW/NX
 * storage, NOT in the managed pool. Caller serializes all operations and
 * performs permission transitions, cache sync, and reader quiescence.
 * This header does not manipulate page tables or publish executable code. */
#define KP_EXTENT_PAGES 1024u
#define KP_EXTENT_PAGE_BYTES 4096u

enum kp_extent_state { KP_EXTENT_FREE, KP_EXTENT_STAGING,
                       KP_EXTENT_LIVE, KP_EXTENT_RETIRED };
struct kp_extent_handle { unsigned int first, count; unsigned long long id; };
struct kp_extent_slot { unsigned long long id; unsigned int count, state; };
struct kp_extent_pool {
    unsigned long long next_id;
    struct kp_extent_slot slots[KP_EXTENT_PAGES];
};

static inline int kp_extent_valid(const struct kp_extent_pool *p,
                                  struct kp_extent_handle h, unsigned int state)
{
    if (!p || !h.id || !h.count || h.first >= KP_EXTENT_PAGES ||
        h.count > KP_EXTENT_PAGES - h.first) return 0;
    if (p->slots[h.first].count != h.count || p->slots[h.first].state != state)
        return 0;
    for (unsigned int i = 0; i < h.count; i++)
        if (p->slots[h.first + i].id != h.id ||
            p->slots[h.first + i].state != state ||
            (i && p->slots[h.first + i].count)) return 0;
    return 1;
}

/* Pool must be zero-initialized once. Never reset it while handles exist. */
static inline int kp_extent_alloc(struct kp_extent_pool *p, unsigned int pages,
                                  unsigned int align, struct kp_extent_handle *out)
{
    if (!p || !out || !pages || pages > KP_EXTENT_PAGES || !align ||
        align > KP_EXTENT_PAGES || (align & (align - 1)) ||
        p->next_id == ~0ULL) return -1;
    for (unsigned int first = 0; first <= KP_EXTENT_PAGES - pages; first += align) {
        unsigned int n = 0;
        while (n < pages && !p->slots[first + n].id &&
               p->slots[first + n].state == KP_EXTENT_FREE &&
               !p->slots[first + n].count) n++;
        if (n != pages) continue;
        unsigned long long id = ++p->next_id;
        for (unsigned int i = 0; i < pages; i++) {
            p->slots[first + i].id = id;
            p->slots[first + i].count = i ? 0 : pages;
            p->slots[first + i].state = KP_EXTENT_STAGING;
        }
        *out = (struct kp_extent_handle){first, pages, id};
        return 0;
    }
    return -1;
}

/* Caller must finish relocation, page permissions and cache sync before publish. */
static inline int kp_extent_publish(struct kp_extent_pool *p, struct kp_extent_handle h)
{
    if (!kp_extent_valid(p, h, KP_EXTENT_STAGING)) return -1;
    for (unsigned int i = 0; i < h.count; i++) p->slots[h.first + i].state = KP_EXTENT_LIVE;
    return 0;
}

/* Caller first prevents new readers. No reuse until reclamation. */
static inline int kp_extent_retire(struct kp_extent_pool *p, struct kp_extent_handle h)
{
    if (!kp_extent_valid(p, h, KP_EXTENT_LIVE) &&
        !kp_extent_valid(p, h, KP_EXTENT_STAGING)) return -1;
    for (unsigned int i = 0; i < h.count; i++) p->slots[h.first + i].state = KP_EXTENT_RETIRED;
    return 0;
}

/* Caller must prove quiescence, make pages NX, and sanitize before reclaim. */
static inline int kp_extent_reclaim(struct kp_extent_pool *p, struct kp_extent_handle h)
{
    if (!kp_extent_valid(p, h, KP_EXTENT_RETIRED)) return -1;
    for (unsigned int i = 0; i < h.count; i++)
        p->slots[h.first + i] = (struct kp_extent_slot){0};
    return 0;
}
#endif
