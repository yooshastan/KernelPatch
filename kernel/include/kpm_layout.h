/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_KPM_LAYOUT_H
#define KP_KPM_LAYOUT_H

/* Host-testable permission layout. No page-table edits or runtime publication.
 * Sections must be visited in RX, R, RW order. All offsets are pool-relative.
 * The caller must use a page-aligned base, validate ELF input independently,
 * and apply final permissions only after relocation and cache synchronization. */
#define KP_LAYOUT_PAGE 4096ULL
#define KP_LAYOUT_LIMIT (1024ULL * KP_LAYOUT_PAGE)
#define KP_LAYOUT_WRITE 1ULL
#define KP_LAYOUT_ALLOC 2ULL
#define KP_LAYOUT_EXEC 4ULL

enum kp_layout_class { KP_LAYOUT_RX, KP_LAYOUT_R, KP_LAYOUT_RW };
struct kp_layout {
    unsigned long long cursor, rx_end, ro_end;
    unsigned int phase, finished;
};

/* Zero initialize. Reject W+X sections, even when zero-sized. */
static inline int kp_layout_classify(unsigned long long flags)
{
    if (!(flags & KP_LAYOUT_ALLOC)) return -1;
    if ((flags & (KP_LAYOUT_WRITE | KP_LAYOUT_EXEC)) ==
        (KP_LAYOUT_WRITE | KP_LAYOUT_EXEC)) return -1;
    if (flags & KP_LAYOUT_EXEC) return KP_LAYOUT_RX;
    if (flags & KP_LAYOUT_WRITE) return KP_LAYOUT_RW;
    return KP_LAYOUT_R;
}

static inline unsigned long long kp_layout_round(unsigned long long n,
                                                  unsigned long long a)
{
    return (n + a - 1) & ~(a - 1);
}

/* Transactional: reject bad input without changing the layout or offset.
 * Alignments above a page need a stronger allocation-base contract. */
static inline int kp_layout_add(struct kp_layout *p, unsigned int cls,
                                unsigned long long size, unsigned long long align,
                                unsigned long long *offset)
{
    if (!p || !offset || p->finished || cls > KP_LAYOUT_RW || cls < p->phase ||
        p->cursor > KP_LAYOUT_LIMIT || size > KP_LAYOUT_LIMIT) return -1;
    if (!align) align = 1;
    if (align > KP_LAYOUT_PAGE || (align & (align - 1))) return -1;
    struct kp_layout next = *p;
    while (next.phase < cls) {
        next.cursor = kp_layout_round(next.cursor, KP_LAYOUT_PAGE);
        if (next.phase == KP_LAYOUT_RX) next.rx_end = next.cursor;
        else next.ro_end = next.cursor;
        next.phase++;
    }
    unsigned long long start = kp_layout_round(next.cursor, align);
    if (start > KP_LAYOUT_LIMIT || size > KP_LAYOUT_LIMIT - start) return -1;
    next.cursor = start + size;
    *p = next;
    *offset = start;
    return 0;
}

/* Includes empty ranges. Final size and boundaries are page multiples. */
static inline int kp_layout_finish(struct kp_layout *p)
{
    unsigned long long unused;
    if (kp_layout_add(p, KP_LAYOUT_RW, 0, 1, &unused)) return -1;
    p->cursor = kp_layout_round(p->cursor, KP_LAYOUT_PAGE);
    p->finished = 1;
    return 0;
}
#endif
