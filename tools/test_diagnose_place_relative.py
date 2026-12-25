#!/usr/bin/env python3
"""Synthetic tests of the independent read-only validator; no vendor image needed."""
import struct
import unittest
from diagnose_place_relative import inspect


def fixture():
    data = bytearray(4096)
    names, markers, tokens, index, offsets = 128, 728, 736, 1536, 2048
    data[56:60] = b"ARM\x64"
    struct.pack_into("<Q", data, 16, len(data))
    data[64:78] = b"Linux version "
    entries = [(b"T_text", 0), (b"Dlinux_banner", 64),
               (b"Dkallsyms_num_syms", names-4), (b"Dkallsyms_names", names),
               (b"Dkallsyms_markers", markers), (b"Dkallsyms_token_table", tokens),
               (b"Dkallsyms_token_index", index), (b"Dkallsyms_offsets", offsets)]
    entries.extend([(b"tother", 3500)] * 292)
    n = len(entries)
    struct.pack_into("<I", data, names-4, n)
    unique = [x[0] for x in entries[:9]]
    token_bytes = b""
    token_positions = []
    for t in unique + [b"x"] * (256-len(unique)):
        token_positions.append(len(token_bytes))
        token_bytes += t + b"\0"
    data[tokens:tokens+len(token_bytes)] = token_bytes
    struct.pack_into("<256H", data, index, *token_positions)
    for i, (symbol, addr) in enumerate(entries):
        data[names+2*i:names+2*i+2] = bytes([1, unique.index(symbol)])
        struct.pack_into("<i", data, offsets+4*i, addr-offsets-4*i)
        if i % 256 == 0:
            struct.pack_into("<I", data, markers+4*(i//256), 2*i)
    return data, (names, markers, tokens, index, offsets)


class PlaceRelativeTest(unittest.TestCase):
    def test_valid(self):
        data, layout = fixture()
        result = inspect(bytes(data), *layout)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["symbol_count"], 300)

    def test_bad_anchor(self):
        data, layout = fixture()
        struct.pack_into("<i", data, layout[-1], 1-layout[-1])
        with self.assertRaises(ValueError):
            inspect(bytes(data), *layout)

    def test_bad_marker(self):
        data, layout = fixture()
        struct.pack_into("<I", data, layout[1]+4, 511)
        with self.assertRaises(ValueError):
            inspect(bytes(data), *layout)

    def test_bad_token(self):
        data, layout = fixture()
        struct.pack_into("<H", data, layout[3], 65535)
        with self.assertRaises(ValueError):
            inspect(bytes(data), *layout)

    def test_truncated(self):
        data, layout = fixture()
        with self.assertRaises(ValueError):
            inspect(bytes(data[:2500]), *layout)


if __name__ == "__main__":
    unittest.main()
