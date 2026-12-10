import copy
from html.parser import HTMLParser
import unittest
from unittest.mock import patch
import replay_demo_m7a as demo
import numbered_lane_m4d as lane

class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.protocol,cls.raws,_=demo.load_sources()
    def test_positive_recomputes_guard(self):
        raw=copy.deepcopy(self.raws[0]);raw['validation']={'status':'POISON_OLD_VERDICT'}
        with patch.object(lane,'verify_claim',wraps=lane.verify_claim) as called:
            r=demo.replay(self.protocol['items'][0],raw)
        called.assert_called_once()
        self.assertEqual(r['validation']['status'],'ACCEPTED_STATIC_RECORD_ONLY')
        self.assertIsNotNone(r['validation']['rendered_claim'])
    def test_real_id_wrong_action_no_claim(self):
        r=demo.replay(self.protocol['items'][1],self.raws[1])
        self.assertEqual(r['selected_id'],self.protocol['items'][1]['record']['evidence_id'])
        self.assertEqual(r['validation']['reason'],'QUESTION_ACTION_NOT_SUPPORTED_BY_RECORD')
        self.assertIsNone(r['validation']['rendered_claim'])
    def test_fixture_abstain(self):
        r=demo.abstain_fixture()
        self.assertEqual(r['display_status'],'FIXTURE_ABSTAINED')
        self.assertFalse(r['new_inference']);self.assertIsNone(r['validation']['rendered_claim'])
    def test_tampered_selection_rejected(self):
        raw=copy.deepcopy(self.raws[0]);raw['machine_serialized_selection']={'id':'wrong'}
        with self.assertRaises(ValueError):demo.replay(self.protocol['items'][0],raw)
    def test_offline_html(self):
        rows=[demo.replay(i,r) for i,r in zip(self.protocol['items'],self.raws)]+[demo.abstain_fixture()]
        page=demo.render(rows)
        class Check(HTMLParser):
            def __init__(self):super().__init__();self.ids=[];self.links=[]
            def handle_starttag(self,tag,attrs):
                a=dict(attrs)
                if tag=='section':self.ids.append(a['id'])
                if tag=='a':self.links.append(a['href'])
                assert tag not in ['script','iframe','img','link','form']
        parser=Check();parser.feed(page)
        self.assertEqual(parser.ids,['positive','counterfactual_question','insufficient_fixture'])
        self.assertEqual(parser.links,['#'+i for i in parser.ids])
        self.assertIn('QUESTION_ACTION_NOT_SUPPORTED_BY_RECORD',page)
        self.assertIn('FIXTURE_ABSTAINED',page)

if __name__=='__main__':unittest.main()
