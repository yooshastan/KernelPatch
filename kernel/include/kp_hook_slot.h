/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_HOOK_SLOT_H
#define KP_HOOK_SLOT_H
/* Experimental fixed 1 MiB pool: first 512 KiB metadata, last 512 KiB code.
 * No published or retired slot is reused in this initial implementation. */
#define KP_HOOK_SLOT_BYTES 4096u
#define KP_HOOK_SLOT_COUNT 128u
#define KP_HOOK_SLOT_POOL_BYTES (2u * KP_HOOK_SLOT_COUNT * KP_HOOK_SLOT_BYTES)
#define KP_HOOK_SLOT_RELO 0u
#define KP_HOOK_SLOT_TRANSIT 256u
enum kp_hook_slot_state { KP_HOOK_SLOT_FREE, KP_HOOK_SLOT_STAGING,
                          KP_HOOK_SLOT_LIVE, KP_HOOK_SLOT_RETIRED };

static inline int kp_hook_slot_offsets(unsigned int i, unsigned int *data, unsigned int *code)
{
    if (i >= KP_HOOK_SLOT_COUNT || !data || !code || data == code) return -1;
    *data = i * KP_HOOK_SLOT_BYTES;
    *code = (i + KP_HOOK_SLOT_COUNT) * KP_HOOK_SLOT_BYTES;
    return 0;
}
#endif
