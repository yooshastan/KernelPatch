/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_KPM_IMAGE_H
#define KP_KPM_IMAGE_H
#include "kpm_extent.h"
#include "kpm_layout.h"

/* Permission lifecycle, independent of the architecture backend. The caller
 * serializes operations; no callbacks may reenter this pool. All page indices
 * are pool-relative. The backend must enforce permissions across aliases and
 * synchronize TLBs. A failed callback may have partially changed permissions.
 * Retired pages are never reused without successful NX, writable, and zeroing
 * operations. Before reclaiming, the caller must drain ALL execution/readers.
 * This helper does not install a page-table backend or certify its safety. */
enum kp_image_prot { KP_IMAGE_R_NX, KP_IMAGE_RW_NX, KP_IMAGE_RX };
struct kp_image_ops {
    int (*protect)(void *, unsigned int, unsigned int, enum kp_image_prot);
    int (*zero)(void *, unsigned int, unsigned int);
    int (*sync_code)(void *, unsigned int, unsigned int);
};

static inline int kp_image_ops_valid(const struct kp_image_ops *ops)
{
    return ops && ops->protect && ops->zero && ops->sync_code;
}

static inline int kp_image_layout_valid(const struct kp_layout *l)
{
    return l && l->finished == 1 && l->phase == KP_LAYOUT_RW && l->cursor &&
        l->cursor <= KP_LAYOUT_LIMIT && l->rx_end &&
        l->rx_end <= l->ro_end && l->ro_end <= l->cursor &&
        !((l->rx_end | l->ro_end | l->cursor) % KP_LAYOUT_PAGE);
}

/* On failure with a nonzero handle, the extent is quarantined for explicit
 * recovery. No code or pointer should be published until sealing succeeds. */
static inline int kp_image_stage(struct kp_extent_pool *p, const struct kp_layout *l,
                                 const struct kp_image_ops *ops, void *ctx,
                                 struct kp_extent_handle *h)
{
    if (!h || h->id || !kp_image_layout_valid(l) || !kp_image_ops_valid(ops)) return -1;
    if (kp_extent_alloc(p, l->cursor / KP_LAYOUT_PAGE, 1, h)) return -1;
    if (ops->protect(ctx, h->first, h->count, KP_IMAGE_R_NX) ||
        ops->protect(ctx, h->first, h->count, KP_IMAGE_RW_NX) ||
        ops->zero(ctx, h->first, h->count)) {
        kp_extent_retire(p, *h);
        return -1;
    }
    return 0;
}

static inline int kp_image_seal(struct kp_extent_pool *p, struct kp_extent_handle h,
                                const struct kp_layout *l, const struct kp_image_ops *ops,
                                void *ctx)
{
    if (!kp_image_layout_valid(l) || !kp_image_ops_valid(ops) ||
        h.count != l->cursor / KP_LAYOUT_PAGE ||
        !kp_extent_valid(p, h, KP_EXTENT_STAGING)) return -1;
    unsigned int rx = l->rx_end / KP_LAYOUT_PAGE;
    unsigned int ro = l->ro_end / KP_LAYOUT_PAGE;
    /* Remove write permissions before enabling execution. Writable data
     * remains NX from staging. Do not expose the image before cache sync. */
    if (ops->protect(ctx, h.first, ro, KP_IMAGE_R_NX) ||
        ops->sync_code(ctx, h.first, rx) ||
        ops->protect(ctx, h.first, rx, KP_IMAGE_RX)) {
        kp_extent_retire(p, h);
        return -1;
    }
    return kp_extent_publish(p, h);
}

/* Only call after preventing new readers and proving existing users quiescent.
 * NX is established for the ENTIRE allocation before granting write access. */
static inline int kp_image_reclaim(struct kp_extent_pool *p, struct kp_extent_handle *h,
                                   const struct kp_image_ops *ops, void *ctx)
{
    if (!h || !kp_image_ops_valid(ops) ||
        !kp_extent_valid(p, *h, KP_EXTENT_RETIRED)) return -1;
    if (ops->protect(ctx, h->first, h->count, KP_IMAGE_R_NX) ||
        ops->protect(ctx, h->first, h->count, KP_IMAGE_RW_NX) ||
        ops->zero(ctx, h->first, h->count)) return -1;
    if (kp_extent_reclaim(p, *h)) return -1;
    *h = (struct kp_extent_handle){0};
    return 0;
}
#endif
