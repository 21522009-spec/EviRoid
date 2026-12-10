import copy
import importlib.util
from pathlib import Path
import unittest
from numbered_lane_m4d import choose,validate_selection
from manifest_evidence import parse_manifest
from sms_guard import receiver_case
from offline_sms_demo import fixtures

class NumberedTests(unittest.TestCase):
    def setUp(self):
        case=receiver_case(parse_manifest(fixtures()['sms_receiver']),'synthetic')
        self.item={'case':case,'record':case['evidence'][0],'requested_action':'android.provider.Telephony.SMS_RECEIVED'}
    def test_selection_and_abstain_tie(self):
        self.assertEqual(choose({'0':0.,'1':1.}),'1');self.assertEqual(choose({'0':1.,'1':1.}),'0')
    def test_nonfinite_rejected(self):
        with self.assertRaises(ValueError):choose({'0':float('nan'),'1':1.})
    def test_valid_citation(self):
        r=validate_selection({'id':self.item['record']['evidence_id']},self.item)
        self.assertEqual(r['status'],'ACCEPTED_STATIC_RECORD_ONLY')
    def test_wrong_citation(self):
        self.assertEqual(validate_selection({'id':'wrong'},self.item)['reason'],'UNKNOWN_CITATION')
    def test_true_id_wrong_question_not_rescued(self):
        self.item['requested_action']='android.provider.Telephony.SMS_DELIVER'
        r=validate_selection({'id':self.item['record']['evidence_id']},self.item)
        self.assertEqual(r['reason'],'QUESTION_ACTION_NOT_SUPPORTED_BY_RECORD');self.assertIsNone(r['rendered_claim'])
    def test_abstain_not_claim(self):
        self.assertEqual(validate_selection({'id':None},self.item)['status'],'MODEL_ABSTAINED')

if __name__=='__main__':unittest.main()
