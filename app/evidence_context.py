"""Supplemental static context. Never upgrades V2 claims to runtime proof."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'research' / 'static_v2'
PATTERN = re.compile(r'^([0-9a-f]+):.*\|([0-9a-f]+): (invoke-[\w/]+) \{[^}]*\}, (L[^;]+;)\.([^:]+):(\S+) // method@', re.I)

def build_context(case):
    snippets = list(case.get('instruction_snippets', []))
    cid = case.get('case_id', '')
    if cid in {'P01','P02','P03','P04','P05','P06'}:
        for path in sorted(ROOT.glob(cid + '_classes*.dex_snippets.json')):
            raw = path.read_bytes()
            for row in json.loads(raw):
                snippets.append({**row, 'source': path.name[len(cid)+1:-len('_snippets.json')],
                    'artifact_sha256': hashlib.sha256(raw).hexdigest(), 'artifact': path.name})
    groups = {}
    details = []
    for e in case.get('evidence', []):
        if e.get('kind') != 'dex_sms_invoke':
            continue
        key = tuple(e.get(k) for k in ('source','caller_class','caller_method','caller_descriptor'))
        groups.setdefault(key, []).append(e)
        matched = None
        for row in snippets:
            instruction = row.get('instruction', [])
            if len(instruction) != 2 or not isinstance(instruction[1], str): continue
            m = PATTERN.match(instruction[1])
            header = '\n'.join(str(x[1]) for x in row.get('method_header', []) if len(x)==2)
            if (m and row.get('source') == e.get('source') and row.get('caller_class') == e.get('caller_class')
                and int(m[1],16) == e.get('dex_byte_offset') and int(m[2],16) == e.get('instruction_offset_code_units')
                and m[3] == e.get('opcode') and m[4]+'->'+m[5]+m[6] == e.get('value')
                and "name          : '"+e.get('caller_method','')+"'" in header
                and "type          : '"+e.get('caller_descriptor','')+"'" in header):
                matched = row; break
        details.append({'evidence_id':e['evidence_id'], 'status':'MATCHED_SAVED_DISASSEMBLY' if matched else 'NO_MATCHING_SNIPPET',
            'instruction': matched.get('instruction') if matched else None,
            'method_header':matched.get('method_header') if matched else None,
            'artifact':matched.get('artifact') if matched else None,
            'artifact_sha256':matched.get('artifact_sha256') if matched else None,
            'dex_sha256':next((d.get('dex_sha256') for d in case.get('dex_files',[]) if d.get('source')==e.get('source')),None)})
    manifest = case.get('manifest_context')
    manifest_file = Path(__file__).resolve().parent / 'samples/manifest_evidence.json'
    if manifest is None and cid in {'P01','P02','P03','P04','P05','P06'} and manifest_file.exists():
        manifest = json.loads(manifest_file.read_text(encoding='utf-8')).get(cid)
    return {'manifest':manifest, 'version':'context-2', 'basis':'Existing extraction records and matching disassembly, not a fresh independent DEX audit.',
        'limitations':['Thứ tự vị trí trong hàm không phải đường chạy hoặc luồng dữ liệu.',
            'Khớp đoạn disassembly không chứng minh hành vi đã chạy; hash chỉ định danh nguồn.',
            'Không có đoạn lệnh phù hợp nghĩa là thiếu ngữ cảnh, không có nghĩa API không tồn tại.'],
        'instructions':details,
        'method_groups':[{'source':k[0],'caller_class':k[1],'caller_method':k[2],'caller_descriptor':k[3],
            'evidence_ids':[e['evidence_id'] for e in sorted(v,key=lambda e:e['dex_byte_offset'])],
            'relation':'same_method_in_address_order_not_dataflow'} for k,v in groups.items()]}
