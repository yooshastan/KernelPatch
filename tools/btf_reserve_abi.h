/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KP_BTF_RESERVE_ABI_H
#define KP_BTF_RESERVE_ABI_H
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

enum kp_btf_reserve_abi { KP_BTF_UNKNOWN, KP_BTF_LEGACY, KP_BTF_MODERN };
static uint32_t kp_btf_u32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
struct kp_btf_view {
    const unsigned char *str;
    size_t str_len;
    const unsigned char **types;
    size_t count;
};
static int kp_btf_name(const struct kp_btf_view *v, const unsigned char *t, const char *name)
{
    size_t off = kp_btf_u32(t), len = strlen(name);
    return off < v->str_len && len < v->str_len - off &&
           !memcmp(v->str + off, name, len) && !v->str[off + len];
}
static unsigned kp_btf_kind(const unsigned char *t) { return (kp_btf_u32(t + 4) >> 24) & 31; }
/* Validate the actual scalar type, not merely the number of arguments. */
static int kp_btf_int(const struct kp_btf_view *v, uint32_t id, unsigned bits, int sign)
{
    for (unsigned depth = 0; depth < 32 && id && id <= v->count; depth++) {
        const unsigned char *t = v->types[id];
        unsigned kind = kp_btf_kind(t);
        if (kind == 1) {
            uint32_t enc = kp_btf_u32(t + 12);
            return kp_btf_u32(t + 8) == bits / 8 && (enc & 255) == bits &&
                   !(enc & 0x00ff0000u) && ((enc >> 24) & 15) == (unsigned)sign;
        }
        if (kind != 8 && kind != 9 && kind != 10 && kind != 11 && kind != 18) return 0;
        id = kp_btf_u32(t + 8);
    }
    return 0;
}
static int kp_btf_flags(const struct kp_btf_view *v, uint32_t id)
{
    if (!id || id > v->count) return 0;
    const unsigned char *t = v->types[id];
    return kp_btf_kind(t) == 6 && kp_btf_u32(t + 8) == 4 && kp_btf_name(v, t, "memblock_flags");
}
/* Input must be a bounded little-endian BTF blob. Reject malformed/unknown types. */
static enum kp_btf_reserve_abi kp_btf_reserve(const unsigned char *b, size_t n)
{
    if (n < 24 || memcmp(b, "\x9f\xeb\x01\x00", 4)) return KP_BTF_UNKNOWN;
    size_t h = kp_btf_u32(b + 4), tl = kp_btf_u32(b + 12),
           so = kp_btf_u32(b + 16), sl = kp_btf_u32(b + 20);
    if (h < 24 || h > n || kp_btf_u32(b + 8) || !tl || tl > so ||
        so > n - h || !sl || sl > n - h - so || b[h + so]) return KP_BTF_UNKNOWN;
    struct kp_btf_view v = { b + h + so, sl, NULL, 0 };
    v.types = calloc(tl / 12 + 1, sizeof(*v.types));
    if (!v.types) return KP_BTF_UNKNOWN;
    static const unsigned char width[] = {0,4,0,12,12,12,8,0,0,0,0,0,0,8,4,12,0,4,0,12};
    size_t p = h, end = h + tl;
    enum kp_btf_reserve_abi result = KP_BTF_UNKNOWN;
    unsigned legacy = 0, modern = 0;
    while (p < end) {
        if (end - p < 12) goto out;
        const unsigned char *t = b + p;
        unsigned k = kp_btf_kind(t), count = kp_btf_u32(t + 4) & 65535;
        if (!k || k >= sizeof(width)) goto out;
        size_t extra = width[k];
        if (k == 4 || k == 5 || k == 6 || k == 13 || k == 15 || k == 19) extra *= count;
        if (extra > end - p - 12) goto out;
        v.types[++v.count] = t;
        p += 12 + extra;
    }
    for (size_t i = 1; i <= v.count; i++) {
        const unsigned char *t = v.types[i];
        if (kp_btf_kind(t) != 12) continue;
        int old = kp_btf_name(&v, t, "memblock_reserve");
        int new = kp_btf_name(&v, t, "__memblock_reserve");
        if (!old && !new) continue;
        uint32_t id = kp_btf_u32(t + 8);
        if (!id || id > v.count) goto out;
        const unsigned char *f = v.types[id];
        unsigned argc = kp_btf_u32(f + 4) & 65535;
        if (kp_btf_kind(f) != 13 || argc != (old ? 2u : 4u) ||
            !kp_btf_int(&v, kp_btf_u32(f + 8), 32, 1) ||
            !kp_btf_int(&v, kp_btf_u32(f + 16), 64, 0) ||
            !kp_btf_int(&v, kp_btf_u32(f + 24), 64, 0)) goto out;
        if (new && (!kp_btf_int(&v, kp_btf_u32(f + 32), 32, 1) ||
                    !kp_btf_flags(&v, kp_btf_u32(f + 40)))) goto out;
        if (old) legacy++; else modern++;
    }
    if (legacy == 1 && !modern) result = KP_BTF_LEGACY;
    if (modern == 1 && !legacy) result = KP_BTF_MODERN;
out:
    free(v.types);
    return result;
}
#endif
