"""Manifest receiver declarations from aapt xmltree, no runtime inference."""
import re
import hashlib

SMS_ACTIONS={'android.provider.Telephony.SMS_RECEIVED','android.provider.Telephony.SMS_DELIVER','android.provider.Telephony.WAP_PUSH_RECEIVED','android.provider.Telephony.WAP_PUSH_DELIVER'}

def parse_manifest(text, source_identity=None):
    artifact_sha256 = hashlib.sha256(text.encode('utf-8')).hexdigest()
    identity = source_identity or artifact_sha256
    identity_kind = 'caller_supplied_source_identity' if source_identity else 'xmltree_text_sha256'
    roots=[]; stack=[]
    for number,line in enumerate(text.splitlines(),1):
        match=re.match(r'^(\s*)E: ([\w-]+) \(line=(\d+)\)',line)
        if match:
            depth=len(match[1]);node={'tag':match[2],'tool_line':number,'binary_xml_line':int(match[3]),'attrs':{},'children':[]}
            while stack and stack[-1][0]>=depth:stack.pop()
            (stack[-1][1]['children'] if stack else roots).append(node)
            stack.append((depth,node));continue
        match=re.match(r'^\s*A: ((?:http://schemas.android.com/apk/res/android:)?[\w:]+)(?:\([^)]*\))?=(.*)$',line)
        if match and stack:
            raw=match[2];quoted=re.match(r'^"([^"]*)"',raw)
            key=match[1].replace('http://schemas.android.com/apk/res/android:', 'android:')
            stack[-1][1]['attrs'][key]={'value':quoted[1] if quoted else None,'raw':raw,'tool_line':number}
    manifests=[n for n in roots if n['tag']=='manifest']
    if len(manifests)!=1:raise ValueError('Missing or ambiguous manifest root')
    # Android prefix must refer to the Android attribute namespace.
    if not re.search(r'^\s*N: android=http://schemas.android.com/apk/res/android(?: \(line=\d+\))?\s*$',text,re.M):
        raise ValueError('Unsupported Android namespace prefix')
    manifest=manifests[0];receivers=[]
    for app_index,app in enumerate([n for n in manifest['children'] if n['tag']=='application'],1):
        if app['tag']!='application':continue
        for receiver_index,node in enumerate([n for n in app['children'] if n['tag']=='receiver'],1):
            if node['tag']!='receiver':continue
            actions=[];filters=[]
            receiver_path=f'/manifest/application[{app_index}]/receiver[{receiver_index}]'
            for filter_index,filt in enumerate([n for n in node['children'] if n['tag']=='intent-filter'],1):
                if filt['tag']!='intent-filter':continue
                filter_path=receiver_path+f'/intent-filter[{filter_index}]'
                filters.append({'path':filter_path,'tool_line':filt['tool_line'],'binary_xml_line':filt['binary_xml_line']})
                for action_index,action in enumerate([n for n in filt['children'] if n['tag']=='action'],1):
                    if action['tag']=='action' and 'android:name' in action['attrs']:
                        actions.append(dict(action['attrs']['android:name'],
                            path=filter_path+f'/action[{action_index}]',filter_path=filter_path,
                            element_tool_line=action['tool_line'],binary_xml_line=action['binary_xml_line']))
            raw_name=node['attrs'].get('android:name',{}).get('value')
            package=manifest['attrs'].get('package',{}).get('value')
            normalized_name=raw_name
            if raw_name and package:
                if raw_name.startswith('.'): normalized_name=package+raw_name
                elif '.' not in raw_name: normalized_name=package+'.'+raw_name
            elif raw_name and (raw_name.startswith('.') or '.' not in raw_name):
                normalized_name=None
            eid='MR_'+hashlib.sha256((identity+'\n'+receiver_path).encode()).hexdigest()
            receivers.append({'evidence_id':eid,'kind':'manifest_receiver_declaration','tool_line':node['tool_line'],
                'source':'AndroidManifest.xml','source_identity':identity,'source_identity_kind':identity_kind,
                'artifact_sha256':artifact_sha256,'path':receiver_path,'binary_xml_line':node['binary_xml_line'],
                'name_raw':raw_name,'name_normalized':normalized_name,'filters':filters,
                'attributes':node['attrs'],'application_permission':app['attrs'].get('android:permission'),
                'actions':actions,'sms_actions':[a for a in actions if a['value'] in SMS_ACTIONS]})
    return {'status':'OK','sms_action_scope':sorted(SMS_ACTIONS),'package':manifest['attrs'].get('package'),'receivers':receivers,
        'receiver_count':len(receivers),'sms_receiver_count':sum(bool(r['sms_actions']) for r in receivers),
        'provenance_version':'manifest-receiver-1.1',
        'limitations':['Khai báo receiver và intent-filter không chứng minh receiver đã nhận SMS.',
        'Không tìm thấy khai báo không loại trừ đăng ký receiver động trong mã.',
        'Thuộc tính vắng mặt hoặc tham chiếu tài nguyên chưa được suy diễn thành giá trị hiệu lực.',
        'tool_line là dòng đầu ra công cụ; binary_xml_line là metadata line từ XML nhị phân, không bảo đảm là dòng mã nguồn gốc.']}

