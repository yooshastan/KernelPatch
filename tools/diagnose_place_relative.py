#!/usr/bin/env python3
"""Read-only validation of ARM64 place-relative kallsyms in a raw Image.

Supply candidate offsets from the parser log/independent analysis. This is
a diagnostic, not a patcher; it does not change the image or enable root.
"""
import argparse
import json
import struct
from pathlib import Path


def inspect(data, names, markers, tokens, index, offsets):
    def require(ok, message):
        if not ok:
            raise ValueError(message)

    require(len(data) >= 64 and data[56:60] == b"ARM\x64", "not a raw ARM64 Image")
    extent = struct.unpack_from("<Q", data, 16)[0]
    require(extent >= len(data), "invalid ARM64 image extent")
    require(4 <= names < markers < tokens < index < offsets <= len(data),
            "invalid candidate layout")
    n = struct.unpack_from("<I", data, names - 4)[0]
    require(0 < n <= 1000000 and offsets + 4*n <= len(data),
            "invalid symbol count or truncated offsets")
    require(index + 512 <= offsets, "truncated token index")
    table = []
    for t in struct.unpack_from("<256H", data, index):
        start = tokens + t
        require(start < index, "token outside token table")
        end = data.find(b"\x00", start, index)
        require(end >= 0, "unterminated token")
        table.append(data[start:end])

    anchors = {
        b"_text": 0,
        b"kallsyms_num_syms": names - 4,
        b"kallsyms_names": names,
        b"kallsyms_markers": markers,
        b"kallsyms_token_table": tokens,
        b"kallsyms_token_index": index,
        b"kallsyms_offsets": offsets,
    }
    found = {}
    p = names
    previous = -1
    for i, (delta,) in enumerate(struct.iter_unpack("<i", data[offsets:offsets+4*n])):
        address = offsets + 4*i + delta
        require(previous <= address <= extent, f"invalid address at index {i}")
        previous = address
        if i % 256 == 0:
            m = markers + 4*(i//256)
            require(m + 4 <= tokens and struct.unpack_from("<I", data, m)[0] == p-names,
                    f"marker mismatch at index {i}")
        require(p < markers, "truncated names")
        length = data[p]
        p += 1
        if length & 128:
            require(p < markers, "truncated extended length")
            length = (length & 127) | (data[p] << 7)
            p += 1
        require(length > 0 and p + length <= markers, "invalid name length")
        symbol = b"".join(table[j] for j in data[p:p+length])[1:]
        p += length
        if symbol in anchors:
            require(address == anchors[symbol], f"anchor mismatch: {symbol!r}")
            found[symbol.decode()] = hex(address)
        if symbol == b"linux_banner":
            require(data[address:address+14] == b"Linux version ", "banner mismatch")
            found["linux_banner"] = hex(address)
    require(all(k.decode() in found for k in anchors) and "linux_banner" in found,
            "required anchors missing")
    return {"format": "place-relative", "symbol_count": n, "anchors": found,
            "image_extent": hex(extent), "last_symbol_offset": hex(previous),
            "status": "PASS"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    for field in ("names", "markers", "tokens", "index", "offsets"):
        parser.add_argument("--" + field, required=True, type=lambda x: int(x, 0))
    args = parser.parse_args()
    try:
        result = inspect(args.image.read_bytes(), args.names, args.markers,
                         args.tokens, args.index, args.offsets)
    except (ValueError, OSError, struct.error) as exc:
        parser.exit(1, f"FAIL: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
