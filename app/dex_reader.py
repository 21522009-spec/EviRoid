"""Extract SMS invoke instructions with SDK dexdump, without executing APKs.

Output offsets explicitly distinguish DEX bytes from method-relative code units.
References: https://source.android.com/docs/core/runtime/dalvik-bytecode
            https://source.android.com/docs/core/runtime/dex-format
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import zipfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE.parents[1] / 'outputs' / 'EviDroid_Static_V2'
SDK = Path(os.environ.get('LOCALAPPDATA', '')) / 'Android/Sdk/build-tools/36.0.0'
TOOL = SDK / 'dexdump.exe'
WORK = BASE / 'results/static_v2'
TARGETS = {'Landroid/telephony/SmsManager;', 'Landroid/telephony/SmsMessage;',
           'Landroid/telephony/gsm/SmsManager;', 'Landroid/telephony/gsm/SmsMessage;'}
OPCODES = dict(zip(['invoke-virtual', 'invoke-super', 'invoke-direct', 'invoke-static', 'invoke-interface'], range(0x6e, 0x73)))
OPCODES.update({k + '/range': v + 6 for k, v in list(OPCODES.items())})
INSTRUCTION = re.compile(r'^([0-9a-f]+):\s+([0-9a-f ]+)\|([0-9a-f]+): (invoke-[\w/]+) \{[^}]*\}, (L[^;]+;)\.([^:]+):(\S+) // method@([0-9a-f]+)\s*$', re.I)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class DexTables:
    """Resolve method indexes from original DEX as a cross-check of dump text."""
    def __init__(self, data):
        self.data = data
        if data[:8] not in [b'dex\n' + v + b'\0' for v in (b'035', b'037', b'038', b'039', b'040')]:
            raise ValueError('Unsupported DEX version; no zero-result inference allowed')
        if self.u32(40) != 0x12345678 or self.u32(32) != len(data):
            raise ValueError('Unsupported endianness or invalid DEX length')
        self.strings_n, self.strings = struct.unpack_from('<II', data, 56)
        self.types_n, self.types = struct.unpack_from('<II', data, 64)
        self.protos_n, self.protos = struct.unpack_from('<II', data, 72)
        self.methods_n, self.methods = struct.unpack_from('<II', data, 88)

    def u32(self, offset):
        return struct.unpack_from('<I', self.data, offset)[0]

    def string(self, idx):
        if not 0 <= idx < self.strings_n:
            raise ValueError('String index out of bounds')
        pos = self.u32(self.strings + idx * 4)
        for _ in range(5):
            byte = self.data[pos]
            pos += 1
            if byte < 128:
                break
        else:
            raise ValueError('Invalid ULEB128 string length')
        # Target Android SMS method names and descriptors are ASCII, also valid MUTF-8.
        return self.data[pos:self.data.index(b'\0', pos)].decode('ascii')

    def type(self, idx):
        if not 0 <= idx < self.types_n:
            raise ValueError('Type index out of bounds')
        return self.string(self.u32(self.types + idx * 4))

    def method(self, idx):
        if not 0 <= idx < self.methods_n:
            raise ValueError('Method index out of bounds')
        cls, proto, name = struct.unpack_from('<HHI', self.data, self.methods + idx * 8)
        if proto >= self.protos_n:
            raise ValueError('Proto index out of bounds')
        _, ret, params = struct.unpack_from('<III', self.data, self.protos + proto * 12)
        args = [] if not params else [self.type(struct.unpack_from('<H', self.data, params + 4 + i * 2)[0]) for i in range(self.u32(params))]
        return self.type(cls), self.string(name), '(' + ''.join(args) + ')' + self.type(ret)


def scan_dump(path, data, dex_name):
    tables = DexTables(data)
    cls = name = proto = None
    code_off = None
    in_methods = False
    method_lines = []
    calls, snippets = [], []
    instruction_count = method_count = 0
    with path.open(encoding='utf-8', errors='replace') as stream:
        for line_no, line in enumerate(stream, 1):
            line = line.rstrip('\r\n')
            match = re.match(r"  Class descriptor\s+: '(.*)'$", line)
            if match:
                cls = match[1]
                in_methods = False
                name = proto = code_off = None
            if re.match(r'  (Direct|Virtual) methods\s+-', line):
                in_methods = True
            elif line.startswith('  source_file_idx'):
                in_methods = False
            if in_methods and re.match(r'    #\d+\s+:', line):
                name = proto = code_off = None
                method_lines = [(line_no, line)]
            if in_methods:
                match = re.match(r"      (name|type)\s+: '(.*)'$", line)
                if match:
                    if match[1] == 'name':
                        name = match[2]
                    else:
                        proto = match[2]
                    method_lines.append((line_no, line))
                match = re.match(r'^([0-9a-f]+):\s+\|\[([0-9a-f]+)\]', line)
                if match:
                    code_off = int(match[1], 16)
                    method_count += 1
                    method_lines.append((line_no, line))
            if re.match(r'^[0-9a-f]+:.*\|[0-9a-f]+: ', line):
                instruction_count += 1
            if 'invoke-' not in line:
                continue
            match = INSTRUCTION.match(line)
            if not match:
                if 'Landroid/telephony/Sms' in line or 'Landroid/provider/Telephony$Sms' in line:
                    raise ValueError(f'Unparsed SMS invoke at dump line {line_no}')
                continue
            byteoff, raw, pc, opcode, target_cls, target_name, target_proto, midx = match.groups()
            if target_cls not in TARGETS and not target_cls.startswith('Landroid/provider/Telephony$Sms'):
                continue
            if not in_methods or not cls or not name or not proto or code_off is None:
                raise ValueError('Missing caller context')
            byteoff, pc, midx = int(byteoff, 16), int(pc, 16), int(midx, 16)
            if opcode not in OPCODES:
                raise ValueError('Unsupported invocation encoding')
            if byteoff != code_off + 16 + 2 * pc:
                raise ValueError('Code offset mismatch')
            size = tables.u32(code_off + 12)
            if pc + 3 > size:
                raise ValueError('Instruction outside code item')
            if data[byteoff] != OPCODES[opcode] or struct.unpack_from('<H', data, byteoff + 2)[0] != midx:
                raise ValueError('Opcode or method index mismatch')
            if bytes.fromhex(raw) != data[byteoff:byteoff + 6]:
                raise ValueError('Instruction bytes mismatch')
            if tables.method(midx) != (target_cls, target_name, target_proto):
                raise ValueError('Resolved method target mismatch')
            value = target_cls + '->' + target_name + target_proto
            calls.append({'kind': 'dex_sms_invoke', 'value': value, 'source': dex_name,
                          'caller_class': cls, 'caller_method': name, 'caller_descriptor': proto,
                          'opcode': opcode, 'dex_byte_offset': byteoff,
                          'code_item_byte_offset': code_off, 'instruction_offset_code_units': pc,
                          'method_index': midx, 'instruction_hex': data[byteoff:byteoff + 6].hex(),
                          'dump_line': line_no, 'source_text': line,
                          'byte_and_method_table_check': 'MATCH',
                          'interpretation_limit': 'Static call site only; runtime execution, reachability, permission grants, argument values and malicious intent are not established.'})
            snippets.append({'caller_class': cls, 'method_header': method_lines.copy(), 'instruction': [line_no, line]})
    if not method_count or not instruction_count:
        raise ValueError('No disassembled method/instruction; treat as incomplete')
    return calls, snippets, {'methods_with_code': method_count, 'instruction_lines': instruction_count}


