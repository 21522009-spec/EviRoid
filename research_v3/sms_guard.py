"""EVI-SMS-M1A: record-level SMS scope and typed citation checks, not semantics.

Consumes existing evidence records without assigning IDs. Receiver records lacking
IDs must be assigned provenance upstream; this module never fabricates that link.
scan_status is an explicit caller contract: NOT_SCANNED/PARTIAL/COMPLETE/ERROR.
"""
from copy import deepcopy
from core import digest
from dex_reader import TARGETS

VERSION = 'sms-guard-1.1'
PERMISSIONS = frozenset('android.permission.' + p for p in (
    'SEND_SMS', 'READ_SMS', 'RECEIVE_SMS', 'WRITE_SMS', 'BROADCAST_SMS'))
# WAP/MMS deliberately excluded from this first SMS-only scope.
ACTIONS = frozenset(('android.provider.Telephony.SMS_RECEIVED',
                     'android.provider.Telephony.SMS_DELIVER'))
OWNERS = frozenset(TARGETS) | {'Landroid/provider/Telephony$Sms$Intents;'}
KINDS = {'permission_declared': 'manifest_permission',
         'api_call_exists': 'dex_sms_invoke',
         'receiver_declared': 'manifest_receiver_declaration'}
RUNTIME = {'sms_sent_at_runtime', 'sms_data_exfiltration', 'malicious_intent',
           'permission_granted_at_runtime', 'sms_received_at_runtime'}
DEX_FIELDS = ('source', 'caller_class', 'caller_method', 'caller_descriptor',
              'opcode', 'dex_byte_offset', 'instruction_offset_code_units')


def receiver_case(manifest_context, case_id):
    """Bridge extractor provenance without renumbering IDs or asserting DEX scan."""
    complete = manifest_context.get('status') == 'OK'
    return {'case_id': case_id,
            'evidence': deepcopy(manifest_context.get('receivers', [])),
            'scan_status': {'manifest': 'COMPLETE' if complete else 'ERROR', 'dex': 'NOT_SCANNED'}}


def in_scope(e):
    kind, value = e.get('kind'), e.get('value')
    if kind == 'manifest_permission':
        return isinstance(value, str) and value in PERMISSIONS
    if kind == 'dex_sms_invoke':
        return (isinstance(value, str) and '->' in value
                and value.split('->', 1)[0] in OWNERS)
    if kind == 'manifest_receiver_declaration':
        return any(isinstance(a, dict) and a.get('value') in ACTIONS
                   for a in e.get('actions', []))
    return False


def select_sms(case):
    records = case['evidence']
    ids = [e.get('evidence_id') for e in records]
    if any(not isinstance(i, str) or not i for i in ids) or len(ids) != len(set(ids)):
        raise ValueError('MISSING_OR_DUPLICATE_SOURCE_IDS')
    selected = [deepcopy(e) for e in records if in_scope(e)]
    scans = case.get('scan_status', {})
    coverage = {}
    for name, kinds in [('dex', {'dex_sms_invoke'}),
                        ('manifest', {'manifest_permission', 'manifest_receiver_declaration'})]:
        state = scans.get(name, 'NOT_SCANNED')
        if state not in {'NOT_SCANNED', 'PARTIAL', 'COMPLETE', 'ERROR'}:
            raise ValueError('INVALID_SCAN_STATUS')
        count = sum(e['kind'] in kinds for e in selected)
        coverage[name] = {'scan_status': state, 'selected_count': count,
                         'finding_status': ('RECORDS_PRESENT' if count else
                            'NO_FINDINGS_IN_SCOPE' if state == 'COMPLETE' else
                            'INSUFFICIENT_SCAN_COVERAGE')}
    return {'version': VERSION, 'case_id': case['case_id'],
            'input_sha256': digest(case), 'evidence': selected,
            'excluded_ids': [e['evidence_id'] for e in records if not in_scope(e)],
            'coverage': coverage}


def verify_claim(claim, case):
    selected = select_sms(case)
    all_records = {e['evidence_id']: e for e in case['evidence']}
    allowed = {e['evidence_id']: e for e in selected['evidence']}
    def result(status, reason, **extra):
        return dict(version=VERSION, status=status, reason=reason,
                    semantic_review='REQUIRED', source_verification='NOT_PERFORMED', **extra)
    if not isinstance(claim, dict) or 'predicate' not in claim:
        return result('MANUAL_REVIEW_REQUIRED', 'FREE_TEXT_NOT_VERIFIED')
    predicate = claim['predicate']
    if not isinstance(predicate, str):
        return result('INVALID', 'INVALID_PREDICATE')
    if claim.get('decision') == 'insufficient_evidence':
        return result('ABSTAINED_NOT_VERIFIED', 'ABSTENTION_NOT_PROOF')
    if claim.get('decision') != 'asserted':
        return result('INVALID', 'INVALID_DECISION')
    if predicate in RUNTIME:
        return result('UNSUPPORTED', 'REQUIRED_BEHAVIOR_PROOF_NOT_AVAILABLE')
    if predicate not in KINDS:
        return result('MANUAL_REVIEW_REQUIRED', 'UNSUPPORTED_PREDICATE')
    ids = claim.get('evidence_ids')
    if not isinstance(ids, list) or any(not isinstance(i, str) for i in ids):
        return result('INVALID', 'INVALID_REFERENCE_LIST')
    if len(ids) != len(set(ids)):
        return result('INVALID', 'DUPLICATE_REFERENCE')
    if not ids:
        return result('INSUFFICIENT_EVIDENCE', 'NO_CITED_SUPPORT')
    refs = claim.get('references')
    if not isinstance(refs, dict):
        return result('INSUFFICIENT_EVIDENCE', 'MISSING_TYPED_REFERENCES')
    for eid in ids:
        if eid not in all_records:
            return result('INVALID', 'UNKNOWN_EVIDENCE_ID', evidence_id=eid)
        if eid not in allowed:
            return result('UNSUPPORTED', 'OUTSIDE_SMS_SCOPE', evidence_id=eid)
        e = allowed[eid]
        if e['kind'] != KINDS[predicate]:
            return result('UNSUPPORTED', 'EVIDENCE_KIND_MISMATCH', evidence_id=eid)
        ref = refs.get(eid)
        if not isinstance(ref, dict):
            return result('INSUFFICIENT_EVIDENCE', 'MISSING_TYPED_REFERENCE', evidence_id=eid)
        if predicate == 'receiver_declared':
            required = ('source', 'tool_line', 'attributes', 'actions')
            # Preserve existing manifest parser's nested name/action locators.
            name = e.get('attributes', {}).get('android:name', {}).get('value')
            target = name
        else:
            required = DEX_FIELDS if predicate == 'api_call_exists' else ('source', 'location', 'location_type')
            target = e.get('value')
        if target is None or any(k not in e or e[k] is None or e[k] == '' for k in required):
            return result('INSUFFICIENT_EVIDENCE', 'SOURCE_FIELDS_MISSING', evidence_id=eid)
        if claim.get('target') != target:
            return result('UNSUPPORTED', 'TARGET_MISMATCH', evidence_id=eid)
        for key in required:
            if key not in ref:
                return result('INSUFFICIENT_EVIDENCE', 'REFERENCE_FIELDS_MISSING', field=key, evidence_id=eid)
            if type(ref[key]) is not type(e[key]) or ref[key] != e[key]:
                return result('UNSUPPORTED', 'REFERENCE_DETAIL_MISMATCH', field=key, evidence_id=eid)
        # Additional structured details cannot silently contradict the record.
        for key, value in ref.items():
            if key not in e or type(value) is not type(e[key]) or value != e[key]:
                return result('UNSUPPORTED', 'REFERENCE_DETAIL_MISMATCH', field=key, evidence_id=eid)
    if set(refs) != set(ids):
        return result('INVALID', 'REFERENCE_IDS_MISMATCH')
    return result('MATCHED_EXTRACTED_RECORD_ONLY', 'TYPED_FIELDS_MATCH_NOT_RUNTIME_OR_SEMANTIC_PROOF')
