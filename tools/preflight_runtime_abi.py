#!/usr/bin/env python3
"""Read-only compatibility preflight: compare native symbol dump and kernel BTF."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path
from audit_memblock_abi import audit

SYMBOL = re.compile(r'^0x([0-9a-fA-F]+)\s+([tTwW])\s+(\S+)$')
COMMON = ('paging_init', 'memblock_phys_alloc_try_nid', 'memblock_phys_free',
          'memblock_mark_nomap', 'memblock_alloc_try_nid',
          'kallsyms_lookup_name', 'vsnprintf', 'sprintf')
CHECKS = ('physical_allocator_signature_matches', 'physical_free_signature_matches',
          'mark_nomap_signature_matches', 'paging_init_signature_matches',
          'virtual_allocator_fallback_signature_matches')


def check_symbols(lines, required, image_size):
    found = {}
    for line in lines:
        m = SYMBOL.fullmatch(line.strip())
        if m and m[3] in required:
            found.setdefault(m[3], set()).add(int(m[1], 16))
    verified = {}
    issues = []
    for name in sorted(required):
        offsets = found.get(name, set())
        if len(offsets) != 1:
            issues.append(f'{name}: missing or ambiguous executable symbol')
            continue
        off = next(iter(offsets))
        if off <= 0 or off % 4 or off + 4 > image_size:
            issues.append(f'{name}: unaligned or outside file-backed image')
            continue
        verified[name] = hex(off)
    return verified, issues


def runtime_capability(data):
    if len(data) < 64 or data[:8].rstrip(b'\0') != b'KP1158':
        raise ValueError('invalid runtime header')
    flags = struct.unpack_from('<Q', data, 16)[0]
    return {'android': bool(flags & 2), 'arm64': not bool(flags & 4),
            'dual_reservation_abi': bool(flags & 8) and not bool(flags & 4)}


def preflight(image, lines, runtime=None):
    info = audit(image)
    issues = [f'BTF check failed: {k}' for k in CHECKS if not info[k]]
    reservation = info['reservation_abi']
    required = set(COMMON)
    if reservation == 'legacy-2-argument':
        required.add('memblock_reserve')
    elif reservation == 'four-argument-wrapper-required':
        required.add('__memblock_reserve')
    else:
        issues.append('reservation ABI unverified')
    # Linux uses one of these names, depending on version.
    lines = list(lines)
    symbols = {m[3] for line in lines if (m := SYMBOL.fullmatch(line.strip()))}
    required.add('_printk' if '_printk' in symbols else 'printk')
    verified, errors = check_symbols(lines, required, len(image))
    issues.extend(errors)
    cap = None if runtime is None else runtime_capability(runtime)
    if cap is not None:
        if not cap['android'] or not cap['arm64']:
            issues.append('runtime is not ARM64 Android')
        if reservation == 'four-argument-wrapper-required' and not cap['dual_reservation_abi']:
            issues.append('runtime lacks modern reservation capability')
    return {'image_sha256': hashlib.sha256(image).hexdigest(),
            'reservation_abi': reservation, 'verified_symbols': verified,
            'signature_and_symbol_checks_pass': not issues,
            'runtime_header': cap, 'issues': issues,
            'runtime_execution_qualified': False, 'patching_authorized': False}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path, help='raw decompressed ARM64 Image')
    p.add_argument('--kptools', required=True, type=Path, help='native kptools executable')
    p.add_argument('--runtime', type=Path, help='optional raw kpimg header capability check')
    a = p.parse_args()
    try:
        image = a.image.read_bytes()
        dump = subprocess.run([str(a.kptools.resolve()), '-d', '-i', str(a.image.resolve())],
                              capture_output=True, text=True, check=True, timeout=120)
        if a.image.read_bytes() != image:
            raise ValueError('input image changed during inspection')
        result = preflight(image, dump.stdout.splitlines(),
                           a.runtime.read_bytes() if a.runtime else None)
        print(json.dumps(result, indent=2, sort_keys=True))
        raise SystemExit(0 if result['signature_and_symbol_checks_pass'] else 1)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        p.exit(1, f'FAIL: {exc}\n')
