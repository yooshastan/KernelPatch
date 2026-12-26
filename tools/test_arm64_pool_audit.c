/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "arm64_pool_audit.h"
int main(void)
{
    unsigned long long rx = 3 | KP_AUDIT_AP_RO | KP_AUDIT_UXN;
    unsigned long long rw = 3 | KP_AUDIT_PXN | KP_AUDIT_UXN;
    unsigned long long ro = rw | KP_AUDIT_AP_RO;
    unsigned int a = kp_mapping_classify(rx, 1), b = kp_mapping_classify(rw, 1);
    assert(a == (KP_MAPPING_VALID | KP_MAPPING_EXEC));
    assert(b == (KP_MAPPING_VALID | KP_MAPPING_WRITE));
    assert(kp_mapping_pair_wx(a, b));
    assert(!kp_mapping_pair_wx(a, kp_mapping_classify(ro, 1)));
    assert(kp_mapping_classify(rx, 0) == KP_MAPPING_UNKNOWN);
    assert(kp_mapping_classify(0, 1) == KP_MAPPING_UNKNOWN);
    assert(kp_mapping_classify(2, 1) == KP_MAPPING_UNKNOWN);
    assert(kp_mapping_classify((rw & ~3ULL) | 1, 1) & KP_MAPPING_BLOCK);
    assert(kp_mapping_classify(rx | KP_AUDIT_CONT, 1) & KP_MAPPING_CONTIG);
    assert(kp_mapping_classify(rx | KP_AUDIT_DBM, 1) & KP_MAPPING_WRITE);
    assert(kp_mapping_classify(rx | KP_AUDIT_AP_USER, 1) & KP_MAPPING_USER);
    assert(kp_mapping_classify(rx & ~KP_AUDIT_UXN, 1) & KP_MAPPING_USER);
    struct kp_mapping_counts c = {0};
    kp_mapping_count(&c, a);
    kp_mapping_count(&c, b);
    kp_mapping_count(&c, kp_mapping_classify(rx | KP_AUDIT_DBM, 1));
    kp_mapping_count(&c, kp_mapping_classify(0, 1));
    kp_mapping_count(&c, kp_mapping_classify((rw & ~3ULL) | 1 | KP_AUDIT_CONT, 1));
    assert(c.pages == 5 && c.unknown == 1 && c.blocks == 1 &&
           c.contiguous == 1 && c.writable == 3 && c.executable == 2 &&
           c.wx == 1 && !c.user);
    puts("PASS: descriptor classification, DBM, block/contiguous leaves, unknown mappings, cross-alias W+X");
    return 0;
}
