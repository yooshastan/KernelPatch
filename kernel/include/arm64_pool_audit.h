/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_ARM64_POOL_AUDIT_H
#define KP_ARM64_POOL_AUDIT_H

/* Read-only classification of ARM64 stage-1 leaf descriptors.
 * This is deliberately conservative: DBM is counted as potentially
 * writable even when the current AP bit is read-only. The caller must
 * independently verify the physical address and page-table walk.
 * These counts are not proof of effective permissions (hierarchical
 * attributes, stage-2 permissions and additional aliases are not audited). */
#define KP_AUDIT_AP_USER (1ULL << 6)
#define KP_AUDIT_AP_RO (1ULL << 7)
#define KP_AUDIT_DBM (1ULL << 51)
#define KP_AUDIT_CONT (1ULL << 52)
#define KP_AUDIT_PXN (1ULL << 53)
#define KP_AUDIT_UXN (1ULL << 54)

enum kp_mapping_flag {
    KP_MAPPING_VALID = 1u,
    KP_MAPPING_BLOCK = 2u,
    KP_MAPPING_CONTIG = 4u,
    KP_MAPPING_WRITE = 8u,
    KP_MAPPING_EXEC = 16u,
    KP_MAPPING_USER = 32u,
    KP_MAPPING_UNKNOWN = 64u
};

static inline unsigned int kp_mapping_classify(unsigned long long desc, int same_phys)
{
    unsigned int type = desc & 3u;
    if (!(type & 1u)) return KP_MAPPING_UNKNOWN;
    if (!same_phys) return KP_MAPPING_UNKNOWN;
    unsigned int f = KP_MAPPING_VALID;
    if (type == 1u) f |= KP_MAPPING_BLOCK;
    if (desc & KP_AUDIT_CONT) f |= KP_MAPPING_CONTIG;
    if (!(desc & KP_AUDIT_AP_RO) || (desc & KP_AUDIT_DBM)) f |= KP_MAPPING_WRITE;
    if (!(desc & KP_AUDIT_PXN)) f |= KP_MAPPING_EXEC;
    if ((desc & KP_AUDIT_AP_USER) || !(desc & KP_AUDIT_UXN)) f |= KP_MAPPING_USER;
    return f;
}

struct kp_mapping_counts {
    unsigned int pages, blocks, contiguous, writable, executable, wx, user, unknown;
};

static inline void kp_mapping_count(struct kp_mapping_counts *c, unsigned int f)
{
    c->pages++;
    if (!(f & KP_MAPPING_VALID)) { c->unknown++; return; }
    if (f & KP_MAPPING_BLOCK) c->blocks++;
    if (f & KP_MAPPING_CONTIG) c->contiguous++;
    if (f & KP_MAPPING_WRITE) c->writable++;
    if (f & KP_MAPPING_EXEC) c->executable++;
    if ((f & (KP_MAPPING_WRITE | KP_MAPPING_EXEC)) ==
        (KP_MAPPING_WRITE | KP_MAPPING_EXEC)) c->wx++;
    if (f & KP_MAPPING_USER) c->user++;
}

/* Count same-physical-page write/execute combinations across known aliases.
 * Unknown mappings must be tracked separately, never treated as safe. */
static inline int kp_mapping_pair_wx(unsigned int a, unsigned int b)
{
    unsigned int both = a | b;
    return (both & (KP_MAPPING_WRITE | KP_MAPPING_EXEC)) ==
           (KP_MAPPING_WRITE | KP_MAPPING_EXEC);
}
#endif
