/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include "btf_reserve_abi.h"

static void put32(unsigned char *p, uint32_t x)
{
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(x >> (8 * i));
}
static void rec(unsigned char **p, uint32_t name, uint32_t kind, uint32_t vlen, uint32_t target)
{
    put32(*p, name); put32(*p + 4, (kind << 24) | vlen); put32(*p + 8, target);
    *p += 12;
}
static size_t fixture(unsigned char *buf, int modern, int wrong_width, int wrong_flags)
{
    static const char strings[] = "\0int\0u64\0memblock_flags\0memblock_reserve\0__memblock_reserve";
    memset(buf, 0, 512);
    memcpy(buf, "\x9f\xeb\x01\x00", 4);
    put32(buf + 4, 24);
    unsigned char *p = buf + 24;
    rec(&p, 1, 1, 0, 4); put32(p, (1u << 24) | 32); p += 4; /* ID 1 */
    rec(&p, 5, 1, 0, wrong_width ? 4 : 8); put32(p, wrong_width ? 32 : 64); p += 4; /* ID 2 */
    rec(&p, 9, 6, 0, 4); /* ID 3 */
    rec(&p, 0, 13, modern ? 4 : 2, 1); /* ID 4 */
    for (unsigned i = 0; i < (modern ? 4u : 2u); i++) {
        put32(p, 0); put32(p + 4, i < 2 ? 2 : i == 2 || wrong_flags ? 1 : 3); p += 8;
    }
    rec(&p, modern ? 41 : 24, 12, 0, 4); /* ID 5 */
    size_t tl = (size_t)(p - buf - 24);
    put32(buf + 12, tl); put32(buf + 16, tl); put32(buf + 20, sizeof(strings));
    memcpy(p, strings, sizeof(strings));
    return (size_t)(p - buf) + sizeof(strings);
}
int main(void)
{
    unsigned char buf[512];
    size_t n = fixture(buf, 0, 0, 0);
    assert(kp_btf_reserve(buf, n) == KP_BTF_LEGACY);
    n = fixture(buf, 1, 0, 0);
    assert(kp_btf_reserve(buf, n) == KP_BTF_MODERN);
    assert(kp_btf_reserve(buf, n - 1) == KP_BTF_UNKNOWN);
    put32(buf + 12, UINT32_MAX);
    assert(kp_btf_reserve(buf, n) == KP_BTF_UNKNOWN);
    n = fixture(buf, 1, 1, 0);
    assert(kp_btf_reserve(buf, n) == KP_BTF_UNKNOWN);
    n = fixture(buf, 1, 0, 1);
    assert(kp_btf_reserve(buf, n) == KP_BTF_UNKNOWN);
    return 0;
}
