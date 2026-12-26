/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_AXION_KPM_POOL_H
#define KP_AXION_KPM_POOL_H
#include "kpm_image.h"

/* Experimental reserved KPM pool. Not a general page-table API.
 * Callers serialize transitions and must not execute staged images.
 * The hook allocator is deliberately not covered by this interface. */
#ifndef CONFIG_X86_64
int kp_axion_pool_required(void);
int kp_axion_pool_ready(void);
int kp_axion_pool_protect(unsigned int first, unsigned int count, enum kp_image_prot prot);
#else
static inline int kp_axion_pool_required(void) { return 0; }
static inline int kp_axion_pool_ready(void) { return 0; }
static inline int kp_axion_pool_protect(unsigned int first, unsigned int count, enum kp_image_prot prot)
{
    (void)first; (void)count; (void)prot;
    return -1;
}
#endif
#endif
