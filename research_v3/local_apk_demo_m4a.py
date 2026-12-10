"""Exactly one pre-exposed local Fossify control; static Manifest only, no model."""
import argparse
import copy
import hashlib
import html
import json
import os
from pathlib import Path
import subprocess
from core import digest
from manifest_evidence import parse_manifest
from sms_guard import receiver_case, select_sms, verify_claim, ACTIONS

ROOT=Path(__file__).resolve().parents[1]
CONTROL=ROOT/'datasets/sms_controls_20261203/FossifyOrg'
EXPECTED='76cb0756d22fae9b8b24683d550d7391963b9b856d331dd536f74de8bf628674'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def declarations(context):
    return [(r['evidence_id'],r['path'],r['name_raw'],r['name_normalized'],
             [(a['path'],a['value']) for a in r['actions']]) for r in context['receivers']]

def make_claims(record):
    eid=record['evidence_id']
    good={'predicate':'receiver_declared','decision':'asserted','target':record['name_raw'],
          'evidence_ids':[eid],'references':{eid:copy.deepcopy(record)}}
    bad=copy.deepcopy(good)
    action=next(a for a in bad['references'][eid]['actions'] if a['value'] in ACTIONS)
    action['value']='org.evidroid.INTENTIONALLY_WRONG_ACTION'
    return good,bad

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);args=p.parse_args()
    apk=CONTROL/'messages-27-foss-release.apk';record_path=CONTROL/'record.json'
    record=json.loads(record_path.read_text(encoding='utf-8'))
    if record['sha256']!=EXPECTED or sha(apk)!=EXPECTED:raise ValueError('CONTROL_RECEIPT_HASH_MISMATCH')
    if record['independent_test_eligible'] is not False or record['license']!='GPL-3.0' or record['tag']!='1.10.3':raise ValueError('CONTROL_PROVENANCE_MISMATCH')
    catalog_path=ROOT/'datasets/sms_controls_20261203/catalog.json'
    catalog=json.loads(catalog_path.read_text(encoding='utf-8'))
    if not any(r.get('sha256')==EXPECTED and r.get('independent_test_eligible') is False for r in catalog['records']):raise ValueError('CONTROL_EXPOSURE_UNCONFIRMED')
    sdk=Path(os.environ['LOCALAPPDATA'])/'Android/Sdk/build-tools/36.0.0'
    for name in ['aapt.exe','aapt2.exe']:
        if not (sdk/name).is_file():raise FileNotFoundError('LOCAL_SDK_MISSING')
    args.out.mkdir(parents=True,exist_ok=False)
    contexts=[];commands=[]
    for name,cmd in [('aapt',[str(sdk/'aapt.exe'),'dump','xmltree',str(apk),'AndroidManifest.xml']),
                     ('aapt2',[str(sdk/'aapt2.exe'),'dump','xmltree',str(apk),'--file','AndroidManifest.xml'])]:
        commands.append(cmd);r=subprocess.run(cmd,capture_output=True,timeout=60)
        (args.out/(name+'.xmltree.txt')).write_bytes(r.stdout)
        (args.out/(name+'.stderr.txt')).write_bytes(r.stderr)
        if r.returncode or len(r.stdout)>10*1024*1024:raise ValueError('MANIFEST_TOOL_FAILED_OR_OVERSIZE')
        contexts.append(parse_manifest(r.stdout.decode('utf-8'),source_identity=EXPECTED))
    if declarations(contexts[0])!=declarations(contexts[1]):raise ValueError('CROSS_TOOL_DECLARATION_MISMATCH')
    case=receiver_case(contexts[0],'FOSSIFY_LOCAL_CONTROL_M4A')
    selected=select_sms(case)
    if not selected['evidence']:raise ValueError('NO_SMS_RECEIVER_CONTROL')
    e=selected['evidence'][0];good,bad=make_claims(e)
    verdicts={'correct':verify_claim(good,case),'wrong_action':verify_claim(bad,case)}
    if verdicts['correct']['status']!='MATCHED_EXTRACTED_RECORD_ONLY' or verdicts['wrong_action']['reason']!='REFERENCE_DETAIL_MISMATCH':raise ValueError('DEMO_VERDICT_UNEXPECTED')
    result={'version':'local-apk-demo-1.0','input_apk':str(apk),'apk_sha256':EXPECTED,
      'source_receipt':str(record_path),'source_receipt_sha256':sha(record_path),'control_catalog_sha256':sha(catalog_path),
      'release':record['release'],'source_revision':record['revision'],'license':record['license'],
      'provenance_note':'Previously exposed open-source legitimate SMS control; benign intention is not independently certified malware-free gold.',
      'analysis':'Fresh offline Manifest dumps from local APK; no install or execution; DEX NOT_SCANNED',
      'model_called':False,'claim_origin':'DETERMINISTIC_RECORD_COPY; wrong candidate is deliberate demo mutation',
      'cross_tool_declarations_match':True,'commands':commands,'tool_sha256':{n:sha(sdk/n) for n in ['aapt.exe','aapt2.exe']},
      'case':case,'selected_record':e,'claims':{'correct':good,'wrong_action':bad},'verdicts':verdicts,
      'artifact_sha256':{n:sha(args.out/n) for n in ['aapt.xmltree.txt','aapt2.xmltree.txt']}}
    output=args.out/'results.json';output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    esc=lambda s:html.escape(str(s))
    content='<h1>EviDroid · APK local thật</h1><p>Fossify Messages 1.10.3 — control mã nguồn mở đã dùng. Phân tích Manifest mới, không chạy APK hoặc mô hình.</p>'
    content+='<section><h2>1. Đầu vào và phạm vi</h2><p>SHA-256: '+EXPECTED+'</p><p>Khớp receipt lưu ngày 03/12. aapt/aapt2 đồng thuận khai báo. DEX chưa quét; không chứng minh runtime, quyền đã cấp hoặc app an toàn.</p></section>'
    content+='<section><h2>2. Bằng chứng có vị trí</h2><p>'+esc(e['source'])+'</p><pre>'+esc(json.dumps(e,ensure_ascii=False,indent=2))+'</pre><p>tool_line là dòng dump; binary_xml_line là metadata XML nhị phân, không đảm bảo là dòng nguồn ban đầu.</p></section>'
    for key,title in [('correct','3A. Trích dẫn đúng'),('wrong_action','3B. Giữ ID nhưng đổi action — cố ý sai')]:
        content+='<section><h2>'+title+'</h2><p>'+esc(verdicts[key]['status'])+' / '+esc(verdicts[key]['reason'])+'</p><details><summary>Claim và verdict nguyên gốc</summary><pre>'+esc(json.dumps({'claim':result['claims'][key],'verdict':verdicts[key]},ensure_ascii=False,indent=2))+'</pre></details></section>'
    content+='<p>Nhận định do luật dựng, không phải model live. Khớp bản ghi không xác minh văn xuôi hay hành vi thực thi. Chỉ candidate bị đổi, APK không bị chỉnh sửa.</p>'
    page='<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EviDroid M4A</title><style>body{font:18px/1.6 system-ui;background:#111827;color:#e5e7eb;max-width:1100px;margin:30px auto;padding:16px}section{background:#1f2937;padding:22px;margin:20px 0;border-radius:14px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:14px}h1,h2{color:#99f6e4}summary{cursor:pointer}</style>'+content+'</html>'
    (args.out/'report.html').write_text(page,encoding='utf-8')
    print(json.dumps({'apk_sha256':EXPECTED,'sms_receivers':len(selected['evidence']),'verdicts':verdicts,'results_sha256':sha(output)}))

if __name__=='__main__':main()
