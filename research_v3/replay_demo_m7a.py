"""Offline replay of saved M4D choices; reruns validation, never inference."""
import argparse
import copy
import hashlib
import html
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT/'app'))
sys.path.insert(0, str(HERE))
from numbered_lane_m4d import choose, validate_selection

VERSION = 'sms-replay-m7a-1.0'
SOURCE = HERE/'numbered_m4d_20261207'
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p): return json.loads(p.read_text(encoding='utf-8'))
def save(p, obj): p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding='utf-8')

def load_sources():
    inputs = {}
    for name in ['EVI_M4A_receipt_2026-12-06.json', 'EVI_M4D_receipt_2026-12-07.json']:
        receipt = ROOT/'docs'/name
        inputs[str(receipt.relative_to(ROOT))] = sha(receipt)
        for relative, expected in read(receipt)['sha256'].items():
            path = ROOT/relative
            if sha(path) != expected: raise ValueError('PRIOR_RECEIPT_MISMATCH: '+relative)
            inputs[str(path.relative_to(ROOT))] = expected
    protocol, results = read(SOURCE/'protocol.json'), read(SOURCE/'results.json')
    if [i['name'] for i in protocol['items']] != ['positive', 'counterfactual_question']:
        raise ValueError('UNEXPECTED_CASES')
    if len(results) != 2: raise ValueError('UNEXPECTED_RESULT_COUNT')
    original = read(HERE/'local_m4a_20261206/results.json')
    for item in protocol['items']:
        if item['record'] != original['selected_record'] or item['case'] != original['case']:
            raise ValueError('SOURCE_PACK_MISMATCH')
    return protocol, results, inputs

def replay(item, raw):
    # Ignore the old validation/expected fields. Recompute from saved real scores.
    token = choose(raw['raw_next_token_logits'])
    if raw['name'] != item['name'] or raw['prompt_sha256'] != item['prompt_sha256']:
        raise ValueError('SAVED_INPUT_MISMATCH')
    if token != raw['selected_token']: raise ValueError('SAVED_TOKEN_MISMATCH')
    selected = {'id': item['options'][token]}
    if selected != raw['machine_serialized_selection']: raise ValueError('SAVED_ID_MISMATCH')
    return {'name':item['name'], 'mode':'REPLAY_SAVED_REAL_QWEN_CHOICE_NO_NEW_INFERENCE',
            'question':item['question'], 'source_origin':item['origin'], 'record':copy.deepcopy(item['record']),
            'selected_token':token, 'selected_id':selected['id'],
            'saved_logits':raw['raw_next_token_logits'], 'validation':validate_selection(selected,item),
            'claim_origin':'DETERMINISTIC_RENDERER_NOT_MODEL_PROSE', 'new_inference':False}

def abstain_fixture():
    item={'case':{'case_id':'M7A_SYNTHETIC_NO_SOURCE','evidence':[]}, 'record':{},
          'requested_action':'android.provider.Telephony.SMS_DELIVER'}
    checked=validate_selection({'id':None},item)
    return {'name':'insufficient_fixture','mode':'SYNTHETIC_ABSTAIN_NO_MODEL_CALL',
            'question':'Có bằng chứng được cung cấp cho receiver SMS_DELIVER không?',
            'source_origin':'FIXTURE_EMPTY_PACK_NOT_AN_APK_SCAN', 'record':None,
            'selected_token':None,'selected_id':None,'validation':checked,
            'display_status':'FIXTURE_ABSTAINED', 'new_inference':False,
            'note':'Trạng thái MODEL_ABSTAINED là tên nhánh của validator dùng lại; ở ca này abstain do fixture cung cấp, không phải lựa chọn AI. Không có nguồn; không kết luận ứng dụng không có hành vi.'}

def render(rows):
    esc=lambda v: html.escape(str(v))
    pretty=lambda v: esc(json.dumps(v,ensure_ascii=False,indent=2))
    sections=[]
    titles=['1. ID đúng, action phù hợp','2. ID thật, action không phù hợp','3. Fixture: chưa đủ bằng chứng']
    for row,title in zip(rows,titles):
        v=row['validation']; record=row['record']; accepted=v['status']=='ACCEPTED_STATIC_RECORD_ONLY'
        status=row.get('display_status',v['status'])
        source='<p>Không có record nguồn trong fixture. Chưa có scan để kết luận vắng hành vi.</p>'
        if record:
            source='<p><b>'+esc(record['source'])+'</b> — '+esc(record['kind'])+'</p><p>Receiver: <code>'+esc(record['name_raw'])+'</code></p><p>Vị trí: <code>'+esc(record['path'])+'</code>; dòng đầu ra công cụ '+esc(record['tool_line'])+'.</p>'
            for a in record['actions']:
                source+='<p>Action: <code>'+esc(a['value'])+'</code><br>Locator: <code>'+esc(a['path'])+'</code>; dòng công cụ '+esc(a['tool_line'])+'.</p>'
            source+='<details><summary>Record nguồn đầy đủ và hash</summary><pre>'+pretty(record)+'</pre></details>'
        claim='<p class="muted">Không tạo claim.</p>'
        if accepted:
            claim='<p>Manifest khai báo receiver <code>'+esc(record['name_raw'])+'</code> với action <code>'+esc(record['actions'][0]['value'])+'</code>. Đây là khai báo tĩnh, chưa chứng minh receiver đã chạy.</p><details><summary>Claim có cấu trúc do renderer tạo</summary><pre>'+pretty(v['rendered_claim'])+'</pre></details>'
        sections.append('<section id="'+row['name']+'"><h2>'+title+'</h2><p class="tag">'+esc(row['mode'])+'</p><h3>Câu hỏi</h3><p>'+esc(row['question'])+'</p><h3>Lựa chọn</h3><p>Option: <b>'+esc(row['selected_token'] if row['selected_token'] is not None else 'abstain do fixture')+'</b> · ID: <code>'+esc(row['selected_id'])+'</code></p><p>'+esc(row['source_origin'])+'</p><h3>Căn cứ nguồn</h3>'+source+'<h3>Kiểm tra được chạy lại</h3><p class="'+('ok' if accepted else 'blocked')+'">'+esc(status)+'</p><p>Lý do: <code>'+esc(v['reason'])+'</code></p><p>'+esc(row.get('note',''))+'</p><h3>Nhận định sau kiểm tra</h3>'+claim+'<details><summary>Kết quả validator đầy đủ</summary><pre>'+pretty(v)+'</pre></details></section>')
    return '''<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EviDroid · SMS replay M7A</title><style>
body{margin:0;background:#0b1220;color:#e7edf7;font:17px/1.65 system-ui}main{max-width:1050px;margin:auto;padding:24px}h1,h2{line-height:1.3}section{background:#162235;padding:24px;margin:24px 0;border:1px solid #33445c;border-radius:14px}a{color:#9dcaff}nav{display:flex;gap:20px;flex-wrap:wrap}code,pre{overflow-wrap:anywhere;white-space:pre-wrap;font-size:.86em}pre{background:#0b1220;padding:14px;border-radius:8px}summary{cursor:pointer;color:#9dcaff}.tag,.muted{color:#becbdd}.ok{color:#86efac;font-weight:bold}.blocked{color:#fcd08a;font-weight:bold}h3{font-size:1em;margin-bottom:4px}@media(max-width:600px){main{padding:12px}section{padding:16px}}@media print{body,section{background:white;color:black}details{display:block}}
</style></head><body><main><h1>EviDroid · Báo cáo SMS có căn cứ</h1><p><b>Replay offline.</b> Hai lựa chọn Qwen thật đã lưu ở M4D; verifier được gọi lại khi tạo báo cáo. Mở HTML không chạy AI, không phân tích APK mới.</p><nav><a href="#positive">Ca đúng</a><a href="#counterfactual_question">Sai action</a><a href="#insufficient_fixture">Thiếu nguồn</a></nav><p>AI chỉ chọn option hữu hạn. Chương trình ánh xạ ID và tạo claim từ record được chấp nhận. Không có fallback hay đối chứng luật trong demo này.</p>'''+''.join(sections)+'''<footer><h2>Giới hạn</h2><p>Nguồn Manifest được trích ở M4A từ control Fossify đã lộ; đây không phải tập test độc lập. Ca sai action là câu hỏi phản thực, không phải APK bị sửa. Dòng công cụ không phải dòng Java/XML nguồn. DEX chưa quét trong demo nguồn; chưa kiểm runtime, malware, vượt quyền hoặc an toàn. Trích dẫn khớp record không đồng nghĩa hành vi đã xảy ra.</p><p>Ca sai action bị bộ kiểm mức liên quan chặn trước sms_guard; ca đúng gọi sms_guard để kiểm claim có cấu trúc. Không lấy việc chặn làm thành công của AI.</p></footer></main></body></html>'''

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    if a.out.exists(): raise FileExistsError('NO_OVERWRITE: '+str(a.out))
    protocol,raws,inputs=load_sources()
    rows=[replay(item,raw) for item,raw in zip(protocol['items'],raws)]+[abstain_fixture()]
    a.out.mkdir(parents=True,exist_ok=False)
    save(a.out/'results.json',{'version':VERSION,'new_inference_count':0,'rows':rows})
    (a.out/'report.html').write_text(render(rows),encoding='utf-8')
    for name in ['replay_demo_m7a.py','numbered_lane_m4d.py','sms_guard.py','local_apk_demo_m4a.py']:
        inputs[str((HERE/name).relative_to(ROOT))]=sha(HERE/name)
    save(a.out/'receipt.json',{'version':VERSION,'input_sha256':inputs,
        'output_sha256':{n:sha(a.out/n) for n in ['results.json','report.html']},
        'verification':'Recomputed via validate_selection and sms_guard; prior verdict fields unused',
        'new_inference_count':0})
    print(json.dumps({'output':str(a.out),'statuses':[r.get('display_status',r['validation']['status']) for r in rows]}))

if __name__=='__main__':main()
