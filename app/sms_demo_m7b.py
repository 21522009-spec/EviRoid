"""Fixed local replay catalog; no request paths, commands, or model loading."""
import html
import json
from pathlib import Path
import sys

RESEARCH = Path(__file__).resolve().parents[1]/'research_v3'
if str(RESEARCH) not in sys.path: sys.path.insert(0,str(RESEARCH))
from replay_demo_m7a import load_sources, replay, abstain_fixture

def evaluate():
    protocol, saved, _ = load_sources()
    rows=[replay(item,raw) for item,raw in zip(protocol['items'],saved)]
    rows.append(abstain_fixture())
    return {'mode':'M7A_REPLAY_VERIFIER_RERUN','new_inference_count':0,'rows':rows}

def fragment(result):
    esc=lambda value:html.escape(str(value))
    pretty=lambda value:esc(json.dumps(value,ensure_ascii=False,indent=2))
    parts=['<section class="panel" id="smsReplay"><h1>Kiểm bằng chứng SMS</h1><p><strong>Replay: hai lựa chọn Qwen thật đã lưu ở M4D và một fixture abstain.</strong> Verifier vừa được chạy lại. Không suy luận AI live, không scan APK mới.</p><p>AI chọn option; chương trình ánh xạ ID và chỉ render claim khi kiểm tra đạt. Không fallback. <a href="/sms-evidence">Chạy lại kiểm tra bộ mẫu cố định</a> · <a href="/">Về tổng quan</a></p></section>']
    for row,title in zip(result['rows'],['Ca đúng','ID thật nhưng sai action','Fixture chưa đủ bằng chứng']):
        v=row['validation'];record=row['record']
        parts.append('<section class="panel"><h2>'+title+'</h2><p>'+esc(row['mode'])+'</p><h3>Câu hỏi</h3><p>'+esc(row['question'])+'</p><h3>Lựa chọn</h3><pre>'+pretty({'option':row['selected_token'],'id':row['selected_id']})+'</pre>')
        if record:
            parts.append('<h3>Nguồn và vị trí</h3><pre>'+pretty({k:record[k] for k in ['kind','source','path','tool_line','name_raw','actions','artifact_sha256']})+'</pre>')
        else:parts.append('<p>Fixture không có record nguồn; không phải kết quả scan APK. Abstain do fixture cung cấp, không phải quyết định của AI.</p>')
        parts.append('<h3>Verdict và lý do</h3><pre>'+pretty({'status':row.get('display_status',v['status']),'reason':v['reason']})+'</pre>')
        if v['status']=='ACCEPTED_STATIC_RECORD_ONLY':
            parts.append('<h3>Claim được chấp nhận — renderer từ record, không phải văn bản AI</h3><pre>'+pretty(v['rendered_claim'])+'</pre>')
        else:parts.append('<p><strong>Không tạo claim.</strong></p>')
        parts.append('<details><summary>Chi tiết verifier và nguồn</summary><pre>'+pretty(row)+'</pre></details></section>')
    parts.append('<section class="panel"><h2>Giới hạn</h2><p>Chỉ đối chiếu record tĩnh đã lưu. DEX chưa quét trong demo nguồn; dòng công cụ không phải dòng Java/XML nguồn. Không chứng minh runtime, vượt quyền, malware hay an toàn. Ca sai action là câu hỏi phản thực, không phải APK bị sửa. Ca này bị bộ kiểm liên quan chặn trước sms_guard; ca đúng gọi sms_guard. Việc chặn không được tính là model chọn đúng.</p></section>')
    return ''.join(parts)
