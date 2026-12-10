"""Actual loopback server smoke; no APK/model calls or external requests."""
import hashlib
import http.client
import json
from pathlib import Path
import subprocess
import sys
import unittest
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]

class AppSMS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc=subprocess.Popen([sys.executable,str(ROOT/'app/server.py'),'--port','0','--no-browser'],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        line=cls.proc.stdout.readline().strip()
        if not line.startswith('EviDroid: http://127.0.0.1:'):
            cls.proc.terminate();cls.proc.wait(timeout=10);raise RuntimeError('SERVER_START_FAILED')
        cls.port=urlsplit(line.split(' ',1)[1]).port
    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate();cls.proc.wait(timeout=10)
        cls.proc.stdout.close();cls.proc.stderr.close()
    def get(self,path,host=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=15)
        try:
            conn.request('GET',path,headers={'Host':host or '127.0.0.1:'+str(self.port)})
            res=conn.getresponse();return res.status,res.read().decode('utf-8')
        finally:conn.close()
    def test_three_cases(self):
        code,body=self.get('/api/sms-evidence');self.assertEqual(code,200)
        data=json.loads(body);a,b,c=data['rows'];self.assertEqual(data['new_inference_count'],0)
        self.assertEqual(a['validation']['status'],'ACCEPTED_STATIC_RECORD_ONLY')
        self.assertIsNotNone(a['validation']['rendered_claim'])
        self.assertEqual(b['validation']['reason'],'QUESTION_ACTION_NOT_SUPPORTED_BY_RECORD')
        self.assertIsNone(b['validation']['rendered_claim'])
        self.assertEqual(c['display_status'],'FIXTURE_ABSTAINED')
        self.assertIsNone(c['validation']['rendered_claim'])
    def test_fixed_input_and_host(self):
        for path in ['/api/sms-evidence?path=C:/x','/sms-evidence?cmd=anything']:
            self.assertEqual(self.get(path)[0],400)
        self.assertEqual(self.get('/api/sms-evidence','example.invalid')[0],403)
    def test_existing_readonly_endpoints(self):
        for path in ['/','/app.js','/style.css','/api/info','/api/job?id=nonexistent']:
            self.assertEqual(self.get(path)[0],200,path)
        self.assertEqual(self.get('/not-a-route')[0],404)
    def test_integrated_page(self):
        code,body=self.get('/sms-evidence');self.assertEqual(code,200)
        for marker in ['id="smsReplay"','id="dataPanel"','/app.js','/style.css','QUESTION_ACTION_NOT_SUPPORTED_BY_RECORD','FIXTURE_ABSTAINED']:
            self.assertIn(marker,body)
        self.assertNotIn('id="smsReplay"',self.get('/')[1])

if __name__=='__main__':unittest.main()
