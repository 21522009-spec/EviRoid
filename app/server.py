"""Loopback-only single-user EviDroid workbench; standard library only."""
import argparse
import concurrent.futures
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import engine
from evidence_context import build_context

BASE = Path(__file__).resolve().parent
DATA = BASE / 'data'
TOKEN = secrets.token_hex(24)
POOL = concurrent.futures.ThreadPoolExecutor(max_workers=1)
LOCK = threading.Lock()
JOBS = {}


def session_dir(sid):
    if len(sid) != 32 or any(c not in '0123456789abcdef' for c in sid):
        raise ValueError('Invalid session ID')
    folder = DATA / sid
    if not folder.is_dir():
        raise ValueError('Session not found')
    return folder


def create_session(case, provenance):
    sid = secrets.token_hex(16)
    folder = DATA / sid
    folder.mkdir(parents=True)
    engine.write_json(folder / 'case.json', case)
    engine.write_json(folder / 'metadata.json', {'created_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                       'provenance': provenance, 'app_version': engine.VERSION,
                       'model': 'unknown', 'provider': 'unknown', 'run_timestamp': 'unknown', 'settings': 'unknown'})
    return sid


def bundle(sid):
    folder = session_dir(sid)
    result = {'session_id': sid}
    for key in ('case', 'checked', 'metadata', 'human_review'):
        path = folder / f'{key}.json'
        result[key] = json.loads(path.read_text(encoding='utf-8')) if path.exists() else None
    if result.get("case"):
        result["evidence_context"] = build_context(result["case"])
    return result


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Do not log APK content, prompts, secrets, or user reports.

    def send(self, value, status=200, content_type='application/json; charset=utf-8', filename=None):
        payload = json.dumps(value, ensure_ascii=False).encode('utf-8') if content_type.startswith('application/json') else value
        if isinstance(payload, str):
            payload = payload.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if filename:
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(payload)

    def trusted_host(self):
        return self.headers.get('Host') in {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}

    def do_GET(self):
        if not self.trusted_host():
            return self.send({'error': 'Invalid Host'}, 403)
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if parsed.path in ('/sms-evidence', '/api/sms-evidence'):
                if parsed.query or self.client_address[0] != '127.0.0.1':
                    return self.send({'error': 'Fixed loopback demo accepts no parameters'}, 400)
                from sms_demo_m7b import evaluate, fragment
                result = evaluate()
                if parsed.path == '/api/sms-evidence':
                    return self.send(result)
                page = (BASE / 'static/index.html').read_text(encoding='utf-8').replace('__TOKEN__', TOKEN)
                page = page.replace('<main id="overview">', '<main id="overview">' + fragment(result), 1)
                return self.send(page, content_type='text/html; charset=utf-8')
            if parsed.path == '/':
                return self.send((BASE / 'static/index.html').read_text(encoding='utf-8').replace('__TOKEN__', TOKEN), content_type='text/html; charset=utf-8')
            if parsed.path == '/synthetic-demo':
                return self.send((BASE / 'static/synthetic-demo.html').read_bytes(), content_type='text/html; charset=utf-8')
            if parsed.path in ('/app.js', '/style.css'):
                return self.send((BASE / 'static' / parsed.path[1:]).read_bytes(), content_type='text/javascript' if parsed.path.endswith('.js') else 'text/css')
            if parsed.path == '/api/info':
                aapt, dex = engine.sdk_tools()
                return self.send({'version': engine.VERSION, 'sdk_available': aapt.is_file() and dex.is_file(),
                                  'samples': [c['case_id'] for c in self.server.samples['cases']]})
            if parsed.path == '/api/session':
                return self.send(bundle(query['id'][0]))
            if parsed.path == '/api/history':
                rows = []
                for folder in sorted(DATA.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:100]:
                    if folder.is_dir() and (folder / 'case.json').exists():
                        obj = bundle(folder.name)
                        rows.append({'id': folder.name, 'case_id': obj['case']['case_id'], 'created': obj['metadata']['created_utc']})
                return self.send(rows)
            if parsed.path == '/api/job':
                with LOCK:
                    value = dict(JOBS.get(query['id'][0], {'status': 'ERROR', 'message': 'Job not found'}))
                return self.send(value)
            if parsed.path == '/api/export':
                obj = bundle(query['id'][0])
                if query.get('format', ['json'])[0] == 'html':
                    return self.send(engine.export_html(obj), content_type='text/html; charset=utf-8', filename='EviDroid_report.html')
                return self.send(obj, filename='EviDroid_report.json')
            return self.send({'error': 'Not found'}, 404)
        except (ValueError, KeyError, OSError) as exc:
            return self.send({'error': str(exc)}, 400)

    def do_POST(self):
        if not self.trusted_host() or self.headers.get('X-EviDroid-Token') != TOKEN:
            return self.send({'error': 'Invalid local session'}, 403)
        try:
            length = int(self.headers.get('Content-Length', '0'))
            limit = engine.MAX_APK if self.path == '/api/analyze' else 2 * 1024 * 1024
            if not 0 < length <= limit:
                return self.send({'error': 'Invalid request size'}, 413)
            self.connection.settimeout(120)
            if self.path == '/api/analyze':
                with LOCK:
                    if any(j['status'] == 'RUNNING' for j in JOBS.values()):
                        return self.send({'error': 'Một APK đang được xử lý; hãy chờ hoàn tất.'}, 409)
                    jid = secrets.token_hex(16)
                    JOBS[jid] = {'status': 'RUNNING', 'message': 'Đang nhận APK'}
                apk = DATA / (jid + '.apk')
                try:
                    remaining = length
                    with apk.open('xb') as f:
                        while remaining:
                            block = self.rfile.read(min(1024 * 1024, remaining))
                            if not block:
                                raise ValueError('Incomplete upload')
                            f.write(block)
                            remaining -= len(block)
                    def progress(message):
                        with LOCK:
                            JOBS[jid]['message'] = message
                    def work():
                        try:
                            case = engine.analyze(apk, progress)
                            sid = create_session(case, 'uploaded_apk_static_analysis')
                            with LOCK:
                                JOBS[jid] = {'status': 'DONE', 'session_id': sid}
                        except Exception as exc:
                            with LOCK:
                                JOBS[jid] = {'status': 'ERROR', 'message': str(exc)}
                        finally:
                            apk.unlink(missing_ok=True)
                    POOL.submit(work)
                    return self.send({'job_id': jid}, 202)
                except Exception:
                    apk.unlink(missing_ok=True)
                    with LOCK:
                        JOBS[jid] = {'status': 'ERROR', 'message': 'Upload failed'}
                    raise
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError('Incomplete request')
            request = json.loads(raw)
            if self.path == '/api/sample':
                original = next(c for c in self.server.samples['cases'] if c['case_id'] == request['case_id'])
                case = {**original, 'extraction_status': original['status'], 'scope': self.server.samples['scope']}
                return self.send({'session_id': create_session(case, 'historical_V2_evidence_demo')})
            folder = session_dir(request['session_id'])
            case = json.loads((folder / 'case.json').read_text(encoding='utf-8'))
            if self.path == '/api/prompt':
                prompt = engine.make_prompt(case)
                (folder / 'prompt.txt').write_text(prompt, encoding='utf-8')
                meta = bundle(folder.name)['metadata']
                meta['prompt_sha256'] = engine.sha(prompt.encode('utf-8'))
                meta['prompt_version'] = 'app-v1.0.0-not-historical-calibration'
                engine.write_json(folder / 'metadata.json', meta)
                return self.send({'prompt': prompt})
            if self.path in ('/api/check', '/api/demo-response'):
                if self.path == '/api/demo-response':
                    if case['case_id'] != 'P02':
                        raise ValueError('Historical response only exists for P02')
                    text = (BASE / 'samples/P02_response.json').read_text(encoding='utf-8')
                else:
                    text = request['response']
                if not isinstance(text, str) or not text.strip():
                    raise ValueError('Response is empty')
                checked = engine.check_response(text, case, bool(request.get('normalize')))
                checked['provenance'] = 'historical_calibration_normalized_response_not_new_run' if self.path.endswith('demo-response') else 'user_pasted_response'
                # Keep every revision; reviewer judgments cannot silently transfer to a new response.
                revision = secrets.token_hex(8)
                (folder / ('raw_' + revision + '.txt')).write_text(text, encoding='utf-8')
                engine.write_json(folder / ('checked_' + revision + '.json'), checked)
                engine.write_json(folder / 'checked.json', checked)
                if (folder / 'human_review.json').exists():
                    (folder / 'human_review.json').rename(folder / ('review_previous_' + revision + '.json'))
                meta = bundle(folder.name)['metadata']
                for k in ('model', 'provider', 'run_timestamp', 'settings'):
                    meta[k] = str(request.get(k, 'unknown'))[:300]
                meta['response_revision'] = revision
                engine.write_json(folder / 'metadata.json', meta)
                return self.send({'checked': checked, 'review_items': engine.review_items(checked)})
            if self.path == '/api/review':
                current = bundle(folder.name)['checked']
                if not current or request.get('response_sha256') != current['raw_response_sha256']:
                    raise ValueError('Response changed; reopen review')
                reviewer = str(request.get('reviewer', '')).strip()
                if not reviewer:
                    raise ValueError('Nhập tên người đánh giá')
                items = request.get('items')
                keys = {r['key'] for r in engine.review_items(current)}
                if not isinstance(items, list) or any(not isinstance(x, dict) or x.get('key') not in keys or x.get('assessment') not in ('', 'supported', 'unsupported', 'uncertain') for x in items):
                    raise ValueError('Invalid review items')
                if len({i['key'] for i in items}) != len(items):
                    raise ValueError('Duplicate review item')
                if any(i.get('assessment') and not str(i.get('reason', '')).strip() for i in items):
                    raise ValueError('Mỗi đánh giá cần có lý do')
                engine.write_json(folder / 'human_review.json', {'reviewer': reviewer[:200], 'items': items,
                                  'response_sha256': current['raw_response_sha256'], 'status': 'USER_ENTERED_NOT_INDEPENDENCE_VERIFIED'})
                return self.send({'saved': True})
            return self.send({'error': 'Not found'}, 404)
        except Exception as exc:
            return self.send({'error': str(exc)}, 400)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args()
    DATA.mkdir(exist_ok=True)
    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    server.daemon_threads = True
    server.samples = json.loads((BASE / 'samples/evidence_v2.json').read_text(encoding='utf-8'))
    url = f'http://127.0.0.1:{server.server_port}'
    print('EviDroid: ' + url, flush=True)
    print('Keep this window open. Ctrl+C stops the local app.', flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        POOL.shutdown(wait=True)


if __name__ == '__main__':
    main()
