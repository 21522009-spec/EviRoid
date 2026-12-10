const $ = id => document.getElementById(id);
let session = null, current = null, checked = null;
const token = document.querySelector('meta[name="app-token"]').content;
function notice(text,error=false){$('notice').textContent=text;$('notice').classList.toggle('error',error)}
async function api(path,body){const r=await fetch(path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-EviDroid-Token':token},body:JSON.stringify(body)});const data=await r.json();if(!r.ok)throw new Error(data.error||r.statusText);return data}
function action(id,fn){$(id).addEventListener('click',async()=>{const b=$(id);b.disabled=true;try{await fn()}catch(e){notice(e.message,true)}finally{b.disabled=false}})}
async function history(){const rows=await api('/api/history');$('history').replaceChildren();for(const r of rows){const option=document.createElement('option');option.value=r.id;option.textContent=r.case_id+' · '+r.created;$('history').append(option)}}
function evidence(){const q=$('filter').value.toLowerCase();$('evidence').replaceChildren();for(const e of current.evidence){if(!JSON.stringify(e).toLowerCase().includes(q))continue;const row=document.createElement('tr');const location=e.kind==='dex_sms_invoke'?e.dex_byte_offset+' byte · '+e.instruction_offset_code_units+' code unit':'Dòng đầu ra '+e.location;for(const text of [e.evidence_id,e.value,e.caller_class?e.caller_class+' → '+e.caller_method+e.caller_descriptor:e.source,location]){const td=document.createElement('td');td.textContent=text;row.append(td)}$('evidence').append(row)}}
function items(result){const report=result?.report;if(!report||typeof report!=='object')return[];let rows=[{key:'summary',text:report.summary}];if(Array.isArray(report.observations))report.observations.forEach((o,i)=>{if(o&&typeof o==='object')rows.push({key:'observation_'+(i+1),evidence_id:o.evidence_id,text:o.statement})});if(Array.isArray(report.limitations))report.limitations.forEach((t,i)=>rows.push({key:'limitation_'+(i+1),text:t}));return rows}
function showChecks(result,saved=null){checked=result;$('checkedPanel').hidden=false;$('checkDetail').textContent=JSON.stringify(result,null,2);$('checkSummary').textContent=result.checks?`${result.checks.matched_evidence_ids.length}/${current.evidence.length} nguồn khớp trường dữ liệu · ${result.structural_issue_count} lỗi cấu trúc/trích dẫn. Nội dung vẫn cần người đọc đánh giá.`:`Chưa đọc được JSON: ${result.status}`;if(result.provenance?.startsWith('historical'))$('checkSummary').textContent+=' Đây là phản hồi lịch sử, không phải lượt LLM mới.';$('review').replaceChildren();$('reviewer').value=saved?.reviewer||'';for(const item of items(result)){const wrap=document.createElement('div');wrap.className='review-item';wrap.dataset.key=item.key;const key=document.createElement('small');key.textContent=item.key+' · '+(item.evidence_id||'');const text=document.createElement('p');text.textContent=typeof item.text==='string'?item.text:JSON.stringify(item.text);const row=document.createElement('div');row.className='row';const select=document.createElement('select');select.setAttribute('aria-label','Đánh giá '+item.key);for(const [v,label] of [['','Chưa đánh giá'],['supported','Được hỗ trợ'],['unsupported','Vượt / mâu thuẫn bằng chứng'],['uncertain','Chưa rõ']]){const op=document.createElement('option');op.value=v;op.textContent=label;select.append(op)}const reason=document.createElement('input');reason.placeholder='Lý do đánh giá';reason.setAttribute('aria-label','Lý do '+item.key);const previous=saved?.items?.find(x=>x.key===item.key);select.value=previous?.assessment||'';reason.value=previous?.reason||'';row.append(select,reason);wrap.append(key,text,row);$('review').append(wrap)}}
async function load(sid){session=sid;const data=await api('/api/session?id='+sid);current=data.case;renderEvidenceContext(data.evidence_context);checked=null;$('workspace').hidden=false;$('checkedPanel').hidden=true;$('caseId').textContent=current.case_id;$('evidenceCount').textContent=current.evidence.length;$('invokeCount').textContent=current.evidence.filter(e=>e.kind==='dex_sms_invoke').length;$('extractStatus').textContent=current.extraction_status||current.status;$('scope').textContent=JSON.stringify({scope:current.scope,errors:current.errors,dex_files:current.dex_files},null,2);$('filter').value='';$('promptText').value='';$('response').value='';$('copy').disabled=true;$('demo').disabled=current.case_id!=='P02';for(const [id,key] of [['model','model'],['provider','provider'],['runTimestamp','run_timestamp'],['settings','settings']])$(id).value=data.metadata?.[key]||'';evidence();if(data.checked)showChecks(data.checked,data.human_review);notice('Đã mở '+current.case_id+'. Dữ liệu được lưu cục bộ.');await history()}
action('load',async()=>load((await api('/api/sample',{case_id:$('sample').value})).session_id));
action('restore',async()=>{if($('history').value)await load($('history').value)});
$('filter').addEventListener('input',evidence);
action('analyze',async()=>{const file=$('apk').files[0];if(!file)throw new Error('Chọn tệp APK trước');if(file.size>200*1024*1024)throw new Error('APK vượt 200 MiB');notice('Đang tải APK lên bộ xử lý cục bộ…');const r=await fetch('/api/analyze',{method:'POST',headers:{'X-EviDroid-Token':token,'Content-Type':'application/octet-stream'},body:file});const d=await r.json();if(!r.ok)throw new Error(d.error);for(;;){await new Promise(resolve=>setTimeout(resolve,2000));const job=await api('/api/job?id='+d.job_id);if(job.status==='ERROR')throw new Error(job.message);if(job.status==='DONE'){await load(job.session_id);break}notice(job.message)}});
action('prompt',async()=>{const d=await api('/api/prompt',{session_id:session});$('promptText').value=d.prompt;$('promptBox').open=true;$('copy').disabled=false;notice('Prompt đã lưu. Dán vào một cuộc trò chuyện LLM mới.')});
action('copy',async()=>{try{await navigator.clipboard.writeText($('promptText').value);notice('Đã sao chép prompt.')}catch{ $('promptText').focus();$('promptText').select();notice('Hãy nhấn Ctrl+C để sao chép vùng đã chọn.')}});
action('check',async()=>{const d=await api('/api/check',{session_id:session,response:$('response').value,normalize:$('normalize').checked,model:$('model').value||'unknown',provider:$('provider').value||'unknown',run_timestamp:$('runTimestamp').value||'unknown',settings:$('settings').value||'unknown'});showChecks(d.checked);notice('Đã lưu phản hồi và kết quả đối chiếu. Chấm nội dung ở phần 04.')});
action('demo',async()=>{const d=await api('/api/demo-response',{session_id:session,model:'Astra Cao (historical, unconfirmed metadata)',provider:'unknown',settings:'unknown',run_timestamp:'unknown'});$('response').value=JSON.stringify(d.checked.report,null,2);showChecks(d.checked);notice('Đã nạp phản hồi P02 lịch sử. Không tính đây là thí nghiệm mới.')});
action('saveReview',async()=>{const rows=[...$('review').children].map(el=>({key:el.dataset.key,assessment:el.querySelector('select').value,reason:el.querySelector('input').value}));await api('/api/review',{session_id:session,response_sha256:checked?.raw_response_sha256,reviewer:$('reviewer').value,items:rows});notice('Đã lưu đánh giá của bạn.')});
for(const [id,format] of [['exportJson','json'],['exportHtml','html']])action(id,async()=>{if(session)window.location.href='/api/export?id='+session+'&format='+format});
(async()=>{try{const info=await api('/api/info');$('sdk').textContent=info.sdk_available?'SDK sẵn sàng · Chạy cục bộ':'Demo sẵn sàng · Chưa tìm thấy SDK';for(const cid of info.samples){const o=document.createElement('option');o.value=cid;o.textContent=cid;$('sample').append(o)}$('sample').value='P02';await history()}catch(e){notice(e.message,true)}})();

// Navigation follows available workflow sections without changing the active session.
const navLinks = [...document.querySelectorAll('.nav-link')];
function syncNavigation(){
  for(const link of navLinks){
    if(link.dataset.needs) link.setAttribute('aria-disabled',String(document.getElementById(link.dataset.needs).hidden));
  }
}
for(const link of navLinks){
  link.addEventListener('click',event=>{
    if(link.getAttribute('aria-disabled')==='true'){
      event.preventDefault();
      notice(link.dataset.needs==='workspace'?'Mở một mẫu hoặc phân tích APK để xem phần này.':'Nạp hoặc kiểm tra phản hồi LLM để xem kết quả.');
      return;
    }
    navLinks.forEach(item=>item.classList.toggle('active',item===link));
    document.querySelector('.breadcrumb strong').textContent=link.textContent.trim().replace(/^[▦⊞⌕▤✓]\s*/, '');
  });
}
const navigationObserver=new MutationObserver(syncNavigation);
for(const id of ['workspace','checkedPanel']) navigationObserver.observe(document.getElementById(id),{attributes:true,attributeFilter:['hidden']});
syncNavigation();

function renderEvidenceContext(context){
 const root=$('evidenceContext');root.replaceChildren();
 if(!context){root.textContent='Chưa có ngữ cảnh bổ sung.';return}
 if(context.manifest){const m=context.manifest;const d=document.createElement('details');const title=document.createElement('summary');title.textContent=m.status==='OK'?'Manifest: '+m.receiver_count+' receiver; '+m.sms_receiver_count+' khớp action SMS/MMS trong phạm vi dò':'Manifest: chưa trích xuất được';const pre=document.createElement('pre');pre.textContent=JSON.stringify(m,null,2);d.append(title,pre);root.append(d)}
 for(const group of context.method_groups){const p=document.createElement('p');p.textContent=group.caller_class+' → '+group.caller_method+group.caller_descriptor+' | '+group.source+' | Cùng hàm theo vị trí: '+group.evidence_ids.join(', ');root.append(p)}
 for(const item of context.instructions){const d=document.createElement('details');const title=document.createElement('summary');title.textContent=item.evidence_id+' · '+(item.instruction?'Đã đối chiếu đoạn lệnh lưu':'Chưa có đoạn lệnh phù hợp');d.append(title);const pre=document.createElement('pre');pre.textContent=JSON.stringify(item,null,2);d.append(pre);root.append(d)}
 const p=document.createElement('p');p.textContent=context.limitations.join(' ');root.append(p);
}
