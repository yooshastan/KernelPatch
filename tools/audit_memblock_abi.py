#!/usr/bin/env python3
"""Read-only ARM64 kernel BTF audit. Input: decompressed Image, not boot.img."""
import argparse
import json
import struct
from pathlib import Path

# Fixed or per-record BTF payload widths (Linux BTF kinds 1-19).
WIDTH = {1: 4, 2: 0, 3: 12, 4: 12, 5: 12, 6: 8, 7: 0, 8: 0,
         9: 0, 10: 0, 11: 0, 12: 0, 13: 8, 14: 4, 15: 12,
         16: 0, 17: 4, 18: 0, 19: 12}
VARIABLE = {4, 5, 6, 13, 15, 19}
TARGETS = {'memblock_reserve', '__memblock_reserve', 'memblock_phys_free',
           'memblock_free', 'memblock_mark_nomap', 'memblock_phys_alloc_try_nid',
           'memblock_alloc_try_nid', 'memblock_virt_alloc_try_nid', 'paging_init'}


def parse_btf(data, offset):
    magic, version, flags, hdr, to, tl, so, sl = struct.unpack_from('<HBBIIIII', data, offset)
    base = offset + hdr
    end = base + to + tl
    strings = data[base + so:base + so + sl]
    if not (magic == 0xeb9f and version == 1 and hdr >= 24 and to == 0
            and 0 < tl <= so and sl > 0 and base + so + sl <= len(data)
            and strings.startswith(b'\0')):
        raise ValueError('invalid BTF header')

    def name(i):
        if not 0 <= i < len(strings):
            raise ValueError('invalid BTF string offset')
        return strings[i:strings.index(0, i)].decode('utf-8', errors='replace')

    records = [None]
    pos = base
    while pos < end:
        if pos + 12 > end:
            raise ValueError('truncated BTF record')
        no, info, target = struct.unpack_from('<III', data, pos)
        kind, count = (info >> 24) & 31, info & 65535
        pos += 12
        size = WIDTH[kind] * (count if kind in VARIABLE else 1)
        if pos + size > end:
            raise ValueError('truncated BTF payload')
        records.append((name(no), kind, target, data[pos:pos + size]))
        pos += size

    def type_name(i):
        if i == 0:
            return 'void'
        if not 0 < i < len(records):
            raise ValueError('invalid BTF type ID')
        n, k, t, _ = records[i]
        if k == 2:
            return 'pointer'
        if k in (9, 10, 11, 18):
            for _ in range(32):
                if not 0 < t < len(records):
                    raise ValueError('invalid modifier target')
                n, k, t, _ = records[t]
                if k not in (9, 10, 11, 18):
                    return 'pointer' if k == 2 else n
            raise ValueError('BTF modifier cycle')
        return n

    signatures = {}
    for n, kind, target, _ in records[1:]:
        if kind != 12 or n not in TARGETS:
            continue
        if not 0 < target < len(records):
            raise ValueError('invalid function prototype ID')
        _, pk, ret, args = records[target]
        if pk != 13:
            raise ValueError('function without FUNC_PROTO')
        sig = {'return': type_name(ret), 'args': [type_name(t) for _, t in struct.iter_unpack('<II', args)]}
        if n in signatures and signatures[n] != sig:
            raise ValueError('conflicting prototypes: ' + n)
        signatures[n] = sig
    return signatures


def classify(signatures):
    two = ['phys_addr_t', 'phys_addr_t']
    def matches(n, ret, args):
        return signatures.get(n) == {'return': ret, 'args': args}
    if matches('memblock_reserve', 'int', two):
        reserve = 'legacy-2-argument'
    elif 'memblock_reserve' not in signatures and matches('__memblock_reserve', 'int', two + ['int', 'memblock_flags']):
        reserve = 'four-argument-wrapper-required'
    else:
        reserve = 'unverified'
    return {'reservation_abi': reserve,
            'physical_allocator_signature_matches': matches('memblock_phys_alloc_try_nid', 'phys_addr_t', two + ['int']),
            'physical_free_signature_matches': matches('memblock_phys_free', 'int', two),
            'mark_nomap_signature_matches': matches('memblock_mark_nomap', 'int', two),
            'paging_init_signature_matches': matches('paging_init', 'void', []),
            'virtual_allocator_symbol_in_btf': 'memblock_virt_alloc_try_nid' in signatures,
            'virtual_allocator_fallback_signature_matches': matches('memblock_alloc_try_nid', 'pointer', ['phys_addr_t'] * 4 + ['int']),
            'runtime_qualified': False}


def audit(data):
    if len(data) < 64 or data[56:60] != b'ARM\x64':
        raise ValueError('expected raw ARM64 Image')
    pos = 0
    while True:
        pos = data.find(b'\x9f\xeb\x01\x00', pos)
        if pos < 0:
            raise ValueError('no usable embedded BTF')
        try:
            signatures = parse_btf(data, pos)
            if 'paging_init' in signatures and any(n in signatures for n in ('memblock_reserve', '__memblock_reserve')):
                return {'btf_offset': hex(pos), 'signatures': signatures, **classify(signatures)}
        except (ValueError, KeyError, struct.error):
            pass
        pos += 4


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path)
    args = p.parse_args()
    try:
        print(json.dumps(audit(args.image.read_bytes()), indent=2, sort_keys=True))
    except (ValueError, OSError) as exc:
        p.exit(1, f'FAIL: {exc}\n')
