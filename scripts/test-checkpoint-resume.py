#!/usr/bin/env python3
"""Kill only this script's scanner child; verify its saved GET frontier resumes.
Uses an ephemeral loopback fixture, not any external target or Docker reset.
"""
import http.server
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
started = threading.Event()
roots = 0
slow_calls = 0

class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        global roots, slow_calls
        code, content = 200, b'ok'
        if self.path == '/':
            roots += 1
            content = b'<a href="/slow">slow</a><a href="/next">next</a>'
        elif self.path == '/slow':
            slow_calls += 1
            if slow_calls == 1:
                started.set()
                time.sleep(3)
        elif self.path != '/next':
            code = 404
        self.send_response(code)
        self.send_header('Content-Type', 'text/html' if self.path == '/' else 'text/plain')
        self.end_headers()
        try:
            self.wfile.write(content)
        except OSError:
            pass  # The deliberately killed child closed its socket.

def main():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='anubis-resume-check-') as temporary:
            home = Path(temporary)
            url = 'http://127.0.0.1:' + str(server.server_port)
            command = [str(ROOT/'bin/anubis'), '--home', str(home), 'scan', '--builtin-only', '--allow-private', '--threads', '1', '--rate', '100', '--max-pages', '10', '--max-requests', '30', url]
            with (home/'parent.log').open('w') as log:
                process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
                try:
                    assert started.wait(12), 'fixture slow request was not reached'
                    with sqlite3.connect(home/'anubis.db') as db:
                        parent = json.loads(db.execute('SELECT result_json FROM scan_results').fetchone()[0])
                    assert any('/slow' in task['url'] for task in parent['frontier'])
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
            result = subprocess.run([str(ROOT/'bin/anubis'), '--home', str(home), 'scan', '--resume-from', parent['id'], '--allow-private', '--threads', '1', '--rate', '100', '--max-pages', '10', '--max-requests', '30'], cwd=ROOT, capture_output=True, text=True, timeout=20)
            assert result.returncode == 0, result.stderr
            with sqlite3.connect(home/'anubis.db') as db:
                rows = [json.loads(row[0]) for row in db.execute('SELECT result_json FROM scan_results')]
            child = next(r for r in rows if r.get('resume_of') == parent['id'])
            assert roots == 1, 'completed root was replayed'
            assert not child.get('frontier'), 'pending GET work was lost'
            assert all(ep['method'] == 'GET' for ep in child['endpoints'])
            print('Hard-kill recovery passed: durable pending GET frontier, parent lineage, no root/POST replay.')
    finally:
        server.shutdown()
        server.server_close()

if __name__ == '__main__':
    main()
