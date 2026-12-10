import copy
import hashlib
import json
import unittest
from device_guard_m9b import fixture,verify

class DeviceFixtureTests(unittest.TestCase):
    def setUp(self):
        self.pack=fixture();self.claim={'predicate':'static_field_reference_exists','decision':'assert',
            'id':self.pack['records'][0]['id'],'reference':copy.deepcopy(self.pack['records'][0])}
    def test_pass_preserves_input(self):
        before=copy.deepcopy((self.claim,self.pack));r=verify(self.claim,self.pack)
        self.assertEqual(r['status'],'MATCHED_FIXTURE_STRUCTURE_ONLY')
        self.assertFalse(r['extractor_verified']);self.assertEqual(before,(self.claim,self.pack))
    def test_wrong_id(self):
        self.claim['id']='wrong';self.assertEqual(verify(self.claim,self.pack)['reason'],'UNKNOWN_ID')
    def test_same_member_different_owner(self):
        self.pack['records'][0]['owner']='Lfixture/unrelated;'
        self.claim['reference']=copy.deepcopy(self.pack['records'][0])
        self.assertEqual(verify(self.claim,self.pack)['reason'],'OWNER_MEMBER_OR_DESCRIPTOR_OUT_OF_SCOPE')
    def test_kind_descriptor_and_claim_detail(self):
        for key,value in [('kind','method_invoke'),('descriptor','I'),('member','SDK_INT')]:
            p=copy.deepcopy(self.pack);p['records'][0][key]=value
            self.assertEqual(verify(self.claim,p)['status'],'REJECTED')
        self.claim['reference']['owner']='wrong'
        self.assertEqual(verify(self.claim,self.pack)['reason'],'REFERENCE_DETAIL_MISMATCH')
    def test_missing_source_locator(self):
        for key in ['sha256','locator','kind']:
            p=copy.deepcopy(self.pack);del p['records'][0]['source'][key]
            self.assertEqual(verify(self.claim,p)['reason'],'MISSING_SOURCE_OR_LOCATOR')
    def test_tampered_hash_locator(self):
        self.pack['artifact_text']+=' '
        self.assertEqual(verify(self.claim,self.pack)['reason'],'SOURCE_HASH_MISMATCH')
        self.pack=fixture();self.pack['records'][0]['source']['locator']='/wrong'
        self.assertEqual(verify(self.claim,self.pack)['reason'],'INVALID_FIXTURE_LOCATOR')
    def test_empty_abstain_and_no_runtime(self):
        p={'origin':'synthetic_fixture','records':[]}
        c={'predicate':'static_field_reference_exists','decision':'abstain'}
        self.assertEqual(verify(c,p)['status'],'ABSTAINED')
        self.assertEqual(verify(self.claim,p)['status'],'INSUFFICIENT_EVIDENCE')
        for predicate in ['runtime_read','device_info_collected','data_sent']:
            c['predicate']=predicate
            self.assertEqual(verify(c,p)['status'],'REJECTED')
    def test_release_sdk_positive(self):
        for member,descriptor in [('RELEASE','Ljava/lang/String;'),('SDK_INT','I')]:
            with self.subTest(member=member):
                p=fixture();e=p['records'][0]
                e.update(owner='Landroid/os/Build$VERSION;',member=member,descriptor=descriptor)
                p['artifact_text']=json.dumps({'reference':{k:e[k] for k in ['kind','owner','member','descriptor']}})
                e['source']['sha256']=hashlib.sha256(p['artifact_text'].encode()).hexdigest()
                c={**self.claim,'reference':copy.deepcopy(e)}
                self.assertEqual(verify(c,p)['status'],'MATCHED_FIXTURE_STRUCTURE_ONLY')
    def test_locator_resolves_wrong_record(self):
        p=fixture();payload=json.loads(p['artifact_text'])
        payload['reference']['member']='RELEASE'
        p['artifact_text']=json.dumps(payload)
        p['records'][0]['source']['sha256']=hashlib.sha256(p['artifact_text'].encode()).hexdigest()
        c={**self.claim,'reference':copy.deepcopy(p['records'][0])}
        self.assertEqual(verify(c,p)['reason'],'LOCATED_SOURCE_MISMATCH')
    def test_malformed_json_shaped_inputs(self):
        for value in [None,[],42,'text',True]:
            with self.subTest(value=value):
                self.assertEqual(verify(value,self.pack)['status'],'REJECTED')
                self.assertEqual(verify(self.claim,value)['status'],'REJECTED')
        for artifact in ['null','[]','42','{"reference":null}','{"reference":{},"reference":{}}','{','\ud800']:
            with self.subTest(artifact=repr(artifact)):
                p=fixture();p['artifact_text']=artifact
                p['records'][0]['source']['sha256']=hashlib.sha256(artifact.encode('utf-8',errors='surrogatepass')).hexdigest()
                self.assertEqual(verify(self.claim,p)['status'],'REJECTED')

if __name__=='__main__':unittest.main()
