#!/usr/bin/env python3
"""Run one bounded SecLists path-discovery lesson on authenticated WebWolf."""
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
BASE = 'http://127.0.0.1:38105'
USERNAME = os.environ.get('WEBGOAT_LAB_USERNAME', 'admin-webgoat')
PASSWORD = os.environ.get('WEBGOAT_LAB_PASSWORD', 'password')
EXPECTED_HASH = '47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a'


def main():
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-webwolf-content-discovery')
    home = run_dir / 'anubis'
    (home / 'wordlists').mkdir(parents=True, mode=0o700)
    source = ROOT / 'anubis-data' / 'wordlists'
    for filename in ('web-content-common.txt', 'SecLists-LICENSE.txt'):
        source_file = source / filename
        assert source_file.is_file(), f'missing pinned corpus file: {filename}'
        target_file = home / 'wordlists' / filename
        shutil.copyfile(source_file, target_file)
        target_file.chmod(0o600)

    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/WebWolf/login', data=urllib.parse.urlencode({
        'username': USERNAME, 'password': PASSWORD,
    }).encode(), timeout=15) as response:
        assert '/login' not in response.url, 'WebWolf fixture login failed'
    sessions = [cookie.value for cookie in jar if len(cookie.value) >= 6]

    with tempfile.TemporaryDirectory(prefix='anubis-webwolf-content-') as temporary:
        temp = Path(temporary)
        cookies = temp / 'cookies.txt'
        jar.save(str(cookies), ignore_discard=True, ignore_expires=True)
        cookies.chmod(0o600)
        request_file = temp / 'requests.json'
        request_file.write_text(json.dumps([{
            'url': BASE + '/WebWolf/',
            'method': 'GET',
            # WebWolf's default browser-oriented 404 page has per-request HTML
            # dynamics; JSON negotiation yields a stable machine error response.
            'headers': {'Accept': ['application/json']},
            'content_discovery': {
                'wordlist': 'web-content-common', 'candidate_exact': 'files',
                'max_candidates': 1,
            },
        }]))
        request_file.chmod(0o600)
        command = [
            str(ROOT / 'bin' / 'anubis'), '--home', str(home), 'scan', '--no-update',
            '--builtin-only', '--skip-katana', '--skip-nuclei', '--allow-private',
            '--target', BASE + '/WebWolf/', '--seed', BASE + '/WebWolf/home',
            '--cookies-file', str(cookies), '--request-file', str(request_file),
            '--threads', '1', '--rate', '1', '--max-pages', '1', '--depth', '0',
            '--max-requests', '30', '--duration', '60s',
        ]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=80)
        output = run.stdout + run.stderr
        assert not any(secret in output for secret in sessions), 'WebWolf session leaked to CLI output'
        print(run.stdout, end='')
        if run.stderr:
            print(run.stderr, end='')
        assert run.returncode == 0, 'WebWolf content-discovery scan failed'
        scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
        artifact_dir = home / 'artifacts' / scan_id
        result = json.loads((artifact_dir / 'result.json').read_text())
        assert result['requests'] <= 30, 'scan exceeded its explicit request budget'
        runs = [item for item in result.get('wordlist_runs', [])
                if item.get('mode') == 'content-discovery']
        assert len(runs) == 1 and runs[0].get('sha256') == EXPECTED_HASH, \
            f'pinned wordlist run missing: {runs}'
        assert runs[0].get('tried') == 1 and runs[0].get('selected') == 1, \
            f'candidate accounting incorrect: {runs[0]}'
        discovered = [endpoint for endpoint in result.get('endpoints', [])
                      if endpoint.get('source') == 'wordlist:web-content-common']
        assert len(discovered) == 1 and discovered[0].get('status_code') == 200 \
            and discovered[0].get('url') == BASE + '/WebWolf/files', \
            f'expected WebWolf files route observation: {discovered}'
        for path in artifact_dir.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                assert not any(secret.encode() in data for secret in sessions), \
                    f'WebWolf session persisted in {path.name}'

    summary = {
        'service': 'webwolf', 'scan_id': scan_id, 'status': result['status'],
        'requests': result['requests'], 'requests_by_stage': result.get('requests_by_stage', {}),
        'wordlist_run': runs[0], 'discovered_routes': discovered,
        'session_leak_check': 'passed',
        'claim': 'one authenticated route observation; not a vulnerability finding',
    }
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    summary_path.chmod(0o600)
    print(json.dumps(summary, sort_keys=True))
    print(f'WebWolf content-discovery summary: {summary_path}')


if __name__ == '__main__':
    main()
