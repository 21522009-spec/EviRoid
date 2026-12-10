"""Synthetic only; no held-out APK or model output used."""
import copy
import unittest
from sms_guard import select_sms, verify_claim


class SmsGuardTests(unittest.TestCase):
    def setUp(self):
        self.permission = dict(evidence_id='SYN-P', kind='manifest_permission',
            value='android.permission.SEND_SMS', source='synthetic-aapt.txt',
            location=6, location_type='tool_output_line', source_sha256='synthetic-only')
        self.dex = dict(evidence_id='SYN-D', kind='dex_sms_invoke',
            value='Landroid/telephony/SmsManager;->sendTextMessage(...)V',
            source='synthetic.dex', caller_class='Lsynthetic/Example;', caller_method='send',
            caller_descriptor='()V', opcode='invoke-virtual', dex_byte_offset=120,
            instruction_offset_code_units=4)
        self.receiver = dict(evidence_id='SYN-R', kind='manifest_receiver_declaration',
            source='synthetic-xmltree.txt', tool_line=12, attributes={'android:name': {'value': '.Receiver', 'tool_line': 13}},
            actions=[{'value': 'android.provider.Telephony.SMS_RECEIVED', 'tool_line': 15}])
        self.other = dict(self.permission, evidence_id='SYN-O', value='android.permission.INTERNET')
        self.case = dict(case_id='synthetic-only', evidence=[self.permission, self.dex, self.receiver, self.other],
                         scan_status={'dex': 'COMPLETE', 'manifest': 'COMPLETE'})

    def claim(self, e, predicate):
        target = e.get('value') if predicate != 'receiver_declared' else '.Receiver'
        return dict(predicate=predicate, target=target, decision='asserted',
                    evidence_ids=[e['evidence_id']], references={e['evidence_id']: copy.deepcopy(e)})

    def test_positive_all_kinds_record_only(self):
        for e, p in [(self.permission, 'permission_declared'), (self.dex, 'api_call_exists'),
                     (self.receiver, 'receiver_declared')]:
            r = verify_claim(self.claim(e, p), self.case)
            self.assertEqual(r['status'], 'MATCHED_EXTRACTED_RECORD_ONLY')
            self.assertEqual(r['semantic_review'], 'REQUIRED')
            self.assertEqual(r['source_verification'], 'NOT_PERFORMED')

    def test_unknown_id(self):
        c = self.claim(self.permission, 'permission_declared'); c['evidence_ids'] = ['missing']
        self.assertEqual(verify_claim(c, self.case)['reason'], 'UNKNOWN_EVIDENCE_ID')

    def test_real_id_wrong_kind(self):
        self.assertEqual(verify_claim(self.claim(self.dex, 'permission_declared'), self.case)['reason'], 'EVIDENCE_KIND_MISMATCH')

    def test_detail_mutations(self):
        for key, wrong in [('caller_method', 'other'), ('source', 'other.dex'),
                           ('dex_byte_offset', 122), ('instruction_offset_code_units', 5),
                           ('opcode', 'invoke-static'), ('caller_class', 'Lother;'),
                           ('caller_descriptor', '(I)V')]:
            c = self.claim(self.dex, 'api_call_exists'); c['references']['SYN-D'][key] = wrong
            self.assertEqual(verify_claim(c, self.case)['reason'], 'REFERENCE_DETAIL_MISMATCH', key)

    def test_permission_position_mismatch(self):
        c = self.claim(self.permission, 'permission_declared'); c['references']['SYN-P']['location'] = 7
        self.assertEqual(verify_claim(c, self.case)['reason'], 'REFERENCE_DETAIL_MISMATCH')

    def test_receiver_action_mismatch(self):
        c = self.claim(self.receiver, 'receiver_declared'); c['references']['SYN-R']['actions'] = []
        self.assertEqual(verify_claim(c, self.case)['reason'], 'REFERENCE_DETAIL_MISMATCH')

    def test_target_mismatch(self):
        c = self.claim(self.permission, 'permission_declared'); c['target'] = 'android.permission.READ_SMS'
        self.assertEqual(verify_claim(c, self.case)['reason'], 'TARGET_MISMATCH')

    def test_outside_scope(self):
        self.assertEqual(verify_claim(self.claim(self.other, 'permission_declared'), self.case)['reason'], 'OUTSIDE_SMS_SCOPE')

    def test_missing_source(self):
        c = self.claim(self.dex, 'api_call_exists'); del self.dex['source']
        self.assertEqual(verify_claim(c, self.case)['reason'], 'SOURCE_FIELDS_MISSING')

    def test_missing_reference_details(self):
        c = self.claim(self.dex, 'api_call_exists'); c['references']['SYN-D'] = {}
        self.assertEqual(verify_claim(c, self.case)['reason'], 'REFERENCE_FIELDS_MISSING')

    def test_empty_evidence(self):
        c = self.claim(self.dex, 'api_call_exists'); c['evidence_ids'] = []
        self.assertEqual(verify_claim(c, self.case)['reason'], 'NO_CITED_SUPPORT')

    def test_runtime_and_free_text(self):
        c = self.claim(self.dex, 'sms_sent_at_runtime')
        self.assertEqual(verify_claim(c, self.case)['status'], 'UNSUPPORTED')
        self.assertEqual(verify_claim('App secretly sent SMS', self.case)['status'], 'MANUAL_REVIEW_REQUIRED')

    def test_no_findings_requires_explicit_complete_scan(self):
        self.case['evidence'] = []
        for state in ['NOT_SCANNED', 'PARTIAL', 'ERROR', 'COMPLETE']:
            self.case['scan_status']['dex'] = state
            expected = 'NO_FINDINGS_IN_SCOPE' if state == 'COMPLETE' else 'INSUFFICIENT_SCAN_COVERAGE'
            self.assertEqual(select_sms(self.case)['coverage']['dex']['finding_status'], expected)
        del self.case['scan_status']
        self.assertEqual(select_sms(self.case)['coverage']['dex']['scan_status'], 'NOT_SCANNED')

    def test_stable_ids_locations_hashes_no_mutation(self):
        before = copy.deepcopy(self.case); out = select_sms(self.case)
        self.assertEqual(out['evidence'], before['evidence'][:3])
        self.assertEqual(self.case, before)
        out['evidence'][0]['location'] = 100
        self.assertEqual(self.case, before)

    def test_duplicate_source_id_rejected(self):
        self.case['evidence'].append(copy.deepcopy(self.dex))
        with self.assertRaises(ValueError): select_sms(self.case)

    def test_no_substring_scope(self):
        self.dex['value'] = 'Lfake/telephony/SmsManager;->sendTextMessage(...)V'
        self.assertNotIn('SYN-D', [e['evidence_id'] for e in select_sms(self.case)['evidence']])

    def test_every_citation_checked(self):
        c = self.claim(self.permission, 'permission_declared')
        c['evidence_ids'].append('SYN-D'); c['references']['SYN-D'] = copy.deepcopy(self.dex)
        self.assertEqual(verify_claim(c, self.case)['reason'], 'EVIDENCE_KIND_MISMATCH')


if __name__ == '__main__':
    unittest.main()
