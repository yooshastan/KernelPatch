#!/usr/bin/env python3
"""Check the linked ARM64 caller save/return contract without booting a device."""
import argparse
import re
import subprocess

SAVE = [0xa9ba7bfd, 0xa90153f3, 0xa9025bf5, 0xa90363f7,
        0xa9046bf9, 0xa90573fb, 0x910003e0]
RESTORE = [0xa9415013, 0xa9425815, 0xa9436017, 0xa9446819,
           0xa945701b, 0xa940781d, 0x9101801f, 0xd65f03c0]


def check(objdump, elf):
    def run(*args):
        return subprocess.check_output([objdump, *args, elf], text=True)
    symbols = {}
    for line in run('-t').splitlines():
        cols = line.split()
        if len(cols) >= 4 and re.fullmatch(r'[0-9a-fA-F]+', cols[0]):
            symbols[cols[-1]] = int(cols[0], 16)
    names = ('_map_start', '_map_end', '_paging_init', 'map_paging_init',
             'kp_return_to_kernel', '_kp_start', '_kp_end')
    if any(n not in symbols for n in names):
        raise ValueError('required return-context symbols missing')
    lo, hi, save, body, restore, kp_lo, kp_hi = (symbols[n] for n in names)
    if not (0 < hi - lo < 4096 and lo <= save < save + 32 <= hi
            and lo <= body < hi and kp_lo <= restore < restore + 32 <= kp_hi
            and hi <= kp_lo):
        raise ValueError('invalid relocated map/return section layout')

    def words(addr):
        out = run('-d', f'--start-address={addr}', f'--stop-address={addr + 32}')
        items = {}
        for line in out.splitlines():
            m = re.match(r'\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+', line)
            if m:
                items[int(m[1], 16)] = int(m[2], 16)
        return [items.get(addr + i * 4) for i in range(8)]

    prologue = words(save)
    if prologue[:7] != SAVE or prologue[7] is None:
        raise ValueError('caller-save frame instructions do not match contract')
    branch = prologue[7]
    if branch & 0xfc000000 != 0x14000000:
        raise ValueError('entry does not tail branch')
    disp = branch & 0x03ffffff
    if disp & 0x02000000:
        disp -= 0x04000000
    if save + 28 + disp * 4 != body:
        raise ValueError('entry tail branch does not target relocated C map body')
    if words(restore) != RESTORE:
        raise ValueError('return trampoline does not match caller-save frame')
    print(f'PASS: explicit 96-byte caller frame, map {hi - lo}/4096 bytes, '
          f'return trampoline outside copied map')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('elf')
    p.add_argument('--objdump', default='aarch64-none-elf-objdump')
    a = p.parse_args()
    try:
        check(a.objdump, a.elf)
    except (ValueError, subprocess.SubprocessError, OSError) as exc:
        p.exit(1, f'FAIL: {exc}\n')
