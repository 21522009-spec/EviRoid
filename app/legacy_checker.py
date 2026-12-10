"""Offline field matching for static V2 evidence; no semantic correctness score."""
import argparse
import csv
import hashlib
import html
import json
from pathlib import Path

FIELDS = {
    'dex_sms_invoke': ('kind', 'value', 'source', 'caller_class', 'caller_method',
                       'caller_descriptor', 'opcode', 'dex_byte_offset',
                       'instruction_offset_code_units'),
    'manifest_permission': ('kind', 'value', 'source', 'location_type', 'location'),
}


def parse(raw):
    text = raw.strip()
    if text.startswith('```') and text.endswith('```'):
        text = '\n'.join(text.splitlines()[1:-1])
    return json.loads(text)


def assess(report, case):
    result = {'schema_errors': [], 'observations': [], 'matched_evidence_ids': [],
              'missing_evidence_ids': [], 'field_coverage': 0.0,
              'semantic_review': 'REQUIRED'}
    sources = {e['evidence_id']: e for e in case['evidence']}
    result['missing_evidence_ids'] = sorted(sources)
    if not isinstance(report, dict):
        result['schema_errors'].append('REPORT_NOT_OBJECT')
        return result
    if report.get('case_id') != case['case_id']:
        result['schema_errors'].append('CASE_ID_MISMATCH')
    if report.get('schema_version') != 'evidroid-v2.0':
        result['schema_errors'].append('SCHEMA_VERSION_MISMATCH')
    if not isinstance(report.get('summary'), str) or not report['summary'].strip():
        result['schema_errors'].append('SUMMARY_EMPTY_OR_NOT_STRING')
    limits = report.get('limitations')
    if not isinstance(limits, list) or not limits or any(not isinstance(x, str) or not x.strip() for x in limits):
        result['schema_errors'].append('LIMITATIONS_EMPTY_OR_INVALID')
    obs = report.get('observations')
    if not isinstance(obs, list):
        result['schema_errors'].append('OBSERVATIONS_NOT_ARRAY')
        return result
    if not obs:
        result['schema_errors'].append('NO_OBSERVATIONS')
    seen, matched = set(), set()
    for i, item in enumerate(obs, 1):
        entry = {'index': i, 'issues': [], 'field_mismatches': [], 'semantic_review': 'REQUIRED'}
        result['observations'].append(entry)
        if not isinstance(item, dict):
            entry['issues'].append('OBSERVATION_NOT_OBJECT')
            continue
        if not isinstance(item.get('statement'), str) or not item['statement'].strip():
            entry['issues'].append('STATEMENT_EMPTY_OR_NOT_STRING')
        eid = item.get('evidence_id')
        if not isinstance(eid, str) or eid not in sources:
            entry['issues'].append('MISSING_OR_UNKNOWN_EVIDENCE_ID')
            continue
        entry['evidence_id'] = eid
        if eid in seen:
            entry['issues'].append('DUPLICATE_EVIDENCE_ID')
        seen.add(eid)
        source = sources[eid]
        ref = item.get('reference')
        if not isinstance(ref, dict):
            entry['issues'].append('REFERENCE_NOT_OBJECT')
            continue
        for field in FIELDS[source['kind']]:
            expected = source[field]
            actual = ref.get(field)
            # bool is an int subclass in Python; exact types prevent true == 1.
            if type(actual) is not type(expected) or actual != expected:
                entry['field_mismatches'].append({'field': field, 'expected': expected, 'actual': actual})
        extra = sorted(set(ref) - set(FIELDS[source['kind']]))
        if extra:
            entry['issues'].append('UNEXPECTED_REFERENCE_FIELDS:' + ','.join(extra))
        if not entry['field_mismatches']:
            matched.add(eid)
    result['matched_evidence_ids'] = sorted(matched)
    result['missing_evidence_ids'] = sorted(set(sources) - matched)
    result['field_coverage'] = len(matched) / len(sources) if sources else None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', default='P02', choices=[f'P{i:02d}' for i in range(1, 7)])
    parser.add_argument('--normalize-chat-escapes', action='store_true',
                        help='Opt-in derived copy only: HTML entities, escaped underscores and trailing backslashes.')
    args = parser.parse_args()
    base = Path(__file__).resolve().parent
    case = json.loads((base / 'inputs' / f'{args.case}_input.json').read_text(encoding='utf-8'))
    response = base / 'responses' / f'{args.case}_V2.txt'
    out = base / 'checks'
    out.mkdir(exist_ok=True)
    result = {'case_id': args.case, 'status': 'PENDING', 'semantic_review': 'REQUIRED'}
    report = None
    if response.exists() and response.read_text(encoding='utf-8-sig').strip():
        raw = response.read_text(encoding='utf-8-sig')
        result['response_sha256'] = hashlib.sha256(response.read_bytes()).hexdigest()
        try:
            report = parse(raw)
            result['input_basis'] = 'AS_RECEIVED_WITH_OPTIONAL_CODE_FENCE'
        except (ValueError, TypeError):
            result['status'] = 'INVALID_JSON_AS_RECEIVED'
            result['original_model_json_validity'] = 'UNDETERMINED_IF_COPY_FORMATTING_CHANGED'
            if args.normalize_chat_escapes:
                text = html.unescape(raw).replace('\\_', '_').replace('\\<', '<').replace('\\*', '*')
                result['normalization_operations'] = ['Decode HTML entities', 'Remove chat escapes before underscore, less-than and asterisk', 'Remove line-ending backslashes']
                text = '\n'.join(line[:-1] if line.endswith('\\') else line for line in text.splitlines())
                try:
                    report = parse(text)
                    result['input_basis'] = 'DERIVED_CHAT_FORMATTING_NORMALIZED'
                    (out / f'{args.case}_derived.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
                except (ValueError, TypeError):
                    result['normalization_status'] = 'STILL_INVALID_JSON'
        if 'input_basis' in result:
            result['status'] = 'CHECKED_FIELDS_ONLY'
            result['checks'] = assess(report, case)
    (out / f'{args.case}_checks.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    if isinstance(report, dict):
        rows = [('summary', '', report.get('summary', ''))]
        if isinstance(report.get('observations'), list):
            rows += [(f'observation_{i}', x.get('evidence_id', ''), x.get('statement', ''))
                     for i, x in enumerate(report['observations'], 1) if isinstance(x, dict)]
        if isinstance(report.get('limitations'), list):
            rows += [(f'limitation_{i}', '', x) for i, x in enumerate(report['limitations'], 1)]
        # Never overwrite a reviewer's completed file.
        review = out / f'{args.case}_review_template.csv'
        if not review.exists():
            with review.open('w', encoding='utf-8-sig', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['field', 'evidence_id', 'text', 'assessment', 'reason', 'reviewer'])
                writer.writerows((*row, '', '', '') for row in rows)
    print(result['status'])
    print('Natural-language claims require separate review.')


if __name__ == '__main__':
    main()
