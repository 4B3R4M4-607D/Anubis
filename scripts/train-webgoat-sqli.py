#!/usr/bin/env python3
"""Exercise WebGoat's read-only SQL Injection lesson 2 with an explicit POST.

Fixture authentication happens here; Anubis receives only a temporary Netscape
cookie jar. The selected lesson query is a SELECT and the scanner remains bounded.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38104'
LESSON = BASE + '/WebGoat/SqlInjection/attack2'
PATCHED_LESSON = BASE + '/WebGoat/SqlInjectionMitigations/attack10a'
# This is the lesson's expected read-only query and returns the seeded Marketing row.
QUERY = "SELECT * FROM employees WHERE department = 'Marketing'"


def main():
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-webgoat-sqli')
    home = run_dir / 'webgoat'
    home.mkdir(parents=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='anubis-webgoat-sqli-') as temporary:
        temp = Path(temporary)
        jar = http.cookiejar.MozillaCookieJar()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
        credentials = {
            'username': os.environ.get('WEBGOAT_LAB_USERNAME', 'admin-webgoat'),
            'password': os.environ.get('WEBGOAT_LAB_PASSWORD', 'password'),
        }
        with opener.open(BASE + '/WebGoat/login', data=urllib.parse.urlencode(credentials).encode(), timeout=15) as response:
            assert '/login' not in response.url, 'WebGoat fixture login failed'
        cookies = temp / 'cookies.txt'
        jar.save(str(cookies), ignore_discard=True, ignore_expires=True)
        os.chmod(cookies, 0o600)
        secrets = [cookie.value for cookie in jar if len(cookie.value) >= 6]

        request_file = temp / 'requests.json'
        form_headers = {'Content-Type': ['application/x-www-form-urlencoded']}
        request_file.write_text(json.dumps([
            {
                'url': LESSON,
                'method': 'POST',
                'headers': form_headers,
                'body': urllib.parse.urlencode({'query': QUERY}),
            },
            {
                'url': PATCHED_LESSON,
                'method': 'POST',
                'headers': form_headers,
                # This lesson endpoint checks seven PreparedStatement exercise
                # fields; empty answers are accepted as a non-mutating baseline.
                'body': urllib.parse.urlencode({'field' + str(index): '' for index in range(1, 8)}),
            },
        ]))
        os.chmod(request_file, 0o600)
        command = [
            str(ROOT / 'bin' / 'anubis'), '--home', str(home), 'scan',
            '--no-update', '--builtin-only', '--allow-private', '--skip-katana',
            '--target', BASE, '--seed', BASE + '/WebGoat/start.mvc',
            '--cookies-file', str(cookies), '--request-file', str(request_file),
            '--threads', '1', '--rate', '2', '--max-pages', '1', '--depth', '0',
            '--max-requests', '120', '--duration', '90s',
        ]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=70)
        combined = result.stdout + result.stderr
        assert not any(secret in combined for secret in secrets), 'WebGoat session cookie leaked to CLI output'
        if result.returncode:
            raise SystemExit('WebGoat SQLi lesson scan failed:\n' + combined)

    artifacts = sorted((home / 'artifacts').glob('*/result.json'), key=lambda item: item.stat().st_mtime, reverse=True)
    assert artifacts, 'WebGoat SQLi result artifact missing'
    data = json.loads(artifacts[0].read_text())
    assert all(not any(secret.encode() in artifact.read_bytes() for secret in secrets)
               for artifact in (home / 'artifacts').rglob('*') if artifact.is_file()), 'session cookie leaked to artifacts'
    findings = [finding for finding in data.get('findings', [])
                if finding.get('url') == LESSON and finding.get('parameter') == 'query'
                and 'SQL injection' in finding.get('title', '')]
    assert findings, 'read-only SQLi positive control did not reach an Anubis SQLi signal'
    assert all(finding.get('status') != 'verified' for finding in findings), 'lesson differential was incorrectly promoted to verified'
    patched_sql_findings = [finding for finding in data.get('findings', [])
                            if finding.get('url') == PATCHED_LESSON and 'SQL injection' in finding.get('title', '')]
    assert not patched_sql_findings, 'PreparedStatement lesson produced an SQLi finding'
    summary = {
        'service': 'webgoat', 'scan_id': data['id'], 'status': data['status'],
        'requests': data['requests'], 'requests_by_stage': data.get('requests_by_stage', {}),
        'findings': [{'title': item['title'], 'status': item['status'], 'parameter': item.get('parameter'),
                      'method': item.get('method'), 'poc_present': bool(item.get('poc'))} for item in findings],
        'patched_control': {'url': PATCHED_LESSON, 'sql_injection_findings': len(patched_sql_findings)},
    }
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)
    print(json.dumps(summary, sort_keys=True))
    print(f'WebGoat SQLi summary: {summary_path}')


if __name__ == '__main__':
    main()
