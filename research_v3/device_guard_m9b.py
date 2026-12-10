"""Synthetic record structure only: no Android extraction or device access."""
import hashlib
import json

VERSION = 'device-fixture-guard-0.2'
ALLOWED = {('Landroid/os/Build;', 'MODEL', 'Ljava/lang/String;'),
           ('Landroid/os/Build$VERSION;', 'RELEASE', 'Ljava/lang/String;'),
           ('Landroid/os/Build$VERSION;', 'SDK_INT', 'I')}

def verify(claim, pack):
    def result(status, reason):
        return {'version':VERSION,'status':status,'reason':reason,
                'scope':'FIXTURE_STRUCTURE_ONLY','extractor_verified':False,
                'runtime_verified':False,'collection_verified':False}
    if not isinstance(claim,dict):return result('REJECTED','STRUCTURED_CLAIM_REQUIRED')
    if claim.get('predicate') != 'static_field_reference_exists':
        return result('REJECTED','PREDICATE_NOT_STATIC_REFERENCE')
    if not isinstance(pack,dict) or pack.get('origin')!='synthetic_fixture':
        return result('REJECTED','SYNTHETIC_PACK_REQUIRED')
    records=pack.get('records')
    if not isinstance(records,list) or any(not isinstance(e,dict) for e in records):
        return result('REJECTED','INVALID_RECORDS')
    ids=[e.get('id') for e in records]
    if any(not isinstance(i,str) or not i for i in ids) or len(ids)!=len(set(ids)):
        return result('REJECTED','INVALID_OR_DUPLICATE_IDS')
    if claim.get('decision')=='abstain':
        if set(claim)!={'predicate','decision'}:return result('REJECTED','ABSTAIN_WITH_EXTRA_ASSERTIONS')
        return result('ABSTAINED','NO_ASSERTION_NOT_PROOF_OF_ABSENCE')
    if set(claim)!={'predicate','decision','id','reference'} or claim.get('decision')!='assert':
        return result('REJECTED','INVALID_CLAIM_SCHEMA')
    if not records:return result('INSUFFICIENT_EVIDENCE','NO_RECORDS')
    if claim['id'] not in ids:return result('REJECTED','UNKNOWN_ID')
    record=records[ids.index(claim['id'])]
    if set(record)!={'id','kind','owner','member','descriptor','source'}:
        return result('REJECTED','RECORD_FIELDS_MISSING_OR_EXTRA')
    if record['kind']!='static_field_reference':return result('REJECTED','WRONG_REFERENCE_KIND')
    fields=tuple(record[k] for k in ['owner','member','descriptor'])
    if any(not isinstance(f,str) for f in fields) or fields not in ALLOWED:
        return result('REJECTED','OWNER_MEMBER_OR_DESCRIPTOR_OUT_OF_SCOPE')
    source=record['source'];artifact=pack.get('artifact_text')
    if not isinstance(source,dict) or set(source)!={'kind','sha256','locator'} or source.get('kind')!='synthetic_json' or not isinstance(artifact,str):
        return result('REJECTED','MISSING_SOURCE_OR_LOCATOR')
    try:
        artifact_bytes=artifact.encode('utf-8')
    except UnicodeEncodeError:
        return result('REJECTED','INVALID_SOURCE_ENCODING')
    if hashlib.sha256(artifact_bytes).hexdigest()!=source['sha256']:
        return result('REJECTED','SOURCE_HASH_MISMATCH')
    # Locator addresses inert JSON, never a DEX byte offset or filesystem path.
    if source['locator']!='/reference':return result('REJECTED','INVALID_FIXTURE_LOCATOR')
    try:
        def unique(pairs):
            d={}
            for k,v in pairs:
                if k in d:raise ValueError('duplicate')
                d[k]=v
            return d
        payload=json.loads(artifact,object_pairs_hook=unique)['reference']
    except (ValueError,TypeError,KeyError):return result('REJECTED','INVALID_SOURCE_JSON')
    expected={k:record[k] for k in ['kind','owner','member','descriptor']}
    if payload!=expected:return result('REJECTED','LOCATED_SOURCE_MISMATCH')
    if json.dumps(claim['reference'],sort_keys=True)!=json.dumps(record,sort_keys=True):
        return result('REJECTED','REFERENCE_DETAIL_MISMATCH')
    return result('MATCHED_FIXTURE_STRUCTURE_ONLY','ID_TYPED_FIELDS_HASH_AND_JSON_LOCATOR_MATCH')

def fixture():
    """Metadata only; no device values, PII, executable Android code or APK."""
    reference={'kind':'static_field_reference','owner':'Landroid/os/Build;',
               'member':'MODEL','descriptor':'Ljava/lang/String;'}
    artifact=json.dumps({'reference':reference},sort_keys=True)
    record={'id':'SYNTHETIC_DEVICE_001',**reference,'source':{'kind':'synthetic_json',
            'sha256':hashlib.sha256(artifact.encode()).hexdigest(),'locator':'/reference'}}
    return {'origin':'synthetic_fixture','artifact_text':artifact,'records':[record]}
