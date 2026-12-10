"""Read class_data ownership directly from DEX (035-040 via DexTables).

Format reference: https://source.android.com/docs/core/runtime/dex-format
This resolves method ownership, not execution or instruction reachability.
"""
import struct


def uleb(data, pos):
    value = 0
    for i in range(5):
        if pos >= len(data):
            raise ValueError('Truncated ULEB128')
        b = data[pos]; pos += 1
        if i == 4 and b > 15:
            raise ValueError('ULEB128 overflow')
        value |= (b & 127) << (7 * i)
        if b < 128:
            return value, pos
    raise ValueError('Invalid ULEB128')


def method_owners(tables, code_offset):
    """Find method_ids referencing this exact code_item; reset indexes per list."""
    data = tables.data
    count, start = struct.unpack_from('<II', data, 96)
    if start + 32 * count > len(data):
        raise ValueError('class_defs out of bounds')
    owners = []
    for i in range(count):
        class_idx = tables.u32(start + i * 32)
        pos = tables.u32(start + i * 32 + 24)
        if not pos:
            continue
        sizes = []
        for _ in range(4):
            n, pos = uleb(data, pos); sizes.append(n)
        if sum(sizes) > len(data):
            raise ValueError('Implausible class_data counts')
        for _ in range(sizes[0] + sizes[1]):
            _, pos = uleb(data, pos); _, pos = uleb(data, pos)
        for n in sizes[2:]:
            idx = 0
            for _ in range(n):
                delta, pos = uleb(data, pos)
                idx += delta
                _, pos = uleb(data, pos)
                off, pos = uleb(data, pos)
                if idx >= tables.methods_n:
                    raise ValueError('encoded_method index out of bounds')
                if off == code_offset:
                    cls, name, proto = tables.method(idx)
                    if cls != tables.type(class_idx):
                        raise ValueError('Method owner/class_def mismatch')
                    owners.append((cls, name, proto))
    return owners
