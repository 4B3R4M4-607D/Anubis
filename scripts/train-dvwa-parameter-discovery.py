#!/usr/bin/env python3
"""Paired authenticated DVWA GET parameter-name discovery lesson."""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38102'
ENDPOINT = BASE + '/vulnerabilities/xss_r/'
EXPECTED_HASH = '91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f'


def main():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/login.php', timeout=10) as response:
        body = response.read().decode(errors='replace')
    token = re.search(r'name=[\'"]user_token[\'"]\s+value=[\'"]([^\'"]+)', body).group(1)
    form = urllib.parse.urlencode({
        'username': os.environ.get('DVWA_LAB_USER', 'admin'),
        'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
        'Login': 'Login', 'user_token': token,
    }).encode()
    with opener.open(BASE + '/login.php', data=form, timeout=10) as response:
        assert '/login.php' not in response.url, 'DVWA fixture login failed'
    session = [cookie.value for cookie in jar if cookie.name == 'PHPSESSID']
    assert session, 'DVWA PHPSESSID missing'

    rows = []
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-dvwa-parameter-discovery')
    run_dir.mkdir(parents=True, mode=0o700)
    for level in ('low', 'impossible'):
        cookie = '; '.join(c.name + '=' + c.value for c in jar if c.name != 'security')
        cookie += '; security=' + level
        with tempfile.TemporaryDirectory(prefix='anubis-dvwa-param-discovery-') as temporary:
            temp = Path(temporary)
            home = run_dir / level / 'anubis'
            home.mkdir(parents=True, mode=0o700)
            wordlists = home / 'wordlists'
            wordlists.mkdir(parents=True, mode=0o700)
            for filename in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
                source = ROOT / 'anubis-data' / 'wordlists' / filename
                assert source.is_file(), f'missing pinned corpus file: {filename}'
                shutil.copyfile(source, wordlists / filename)
                (wordlists / filename).chmod(0o600)
            headers = temp / 'headers.txt'
            headers.write_text('Cookie: ' + cookie + '\n')
            headers.chmod(0o600)
            request_file = temp / 'requests.json'
            spec = {
                'url': ENDPOINT + '?Submit=Submit',
                'method': 'GET',
                'parameter_discovery': {
                    'wordlist': 'web-parameter-names', 'candidate_exact': 'name',
                    'candidate_value': 'anubis', 'max_candidates': 1,
                },
            }
            if level == 'impossible':
                spec['token_source_url'] = ENDPOINT
                spec['token_field'] = 'user_token'
            request_file.write_text(json.dumps([spec]))
            request_file.chmod(0o600)
            command = [
                str(ROOT / 'bin' / 'anubis'), '--home', str(home), 'scan',
                '--no-update', '--builtin-only', '--skip-katana', '--skip-nuclei',
                '--allow-private', '--target', BASE, '--seed', ENDPOINT + '?Submit=Submit',
                '--headers-file', str(headers), '--request-file', str(request_file),
                '--exclude', BASE + '/vulnerabilities/csrf',
                '--exclude', BASE + '/vulnerabilities/exec',
                '--exclude', BASE + '/vulnerabilities/brute',
                '--threads', '1', '--rate', '1', '--max-pages', '1', '--depth', '0',
                '--max-requests', '40', '--duration', '75s',
            ]
            run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=90)
            output = run.stdout + run.stderr
            assert not any(value in output for value in session), 'session leaked to CLI output'
            print(run.stdout, end='')
            if run.stderr:
                print(run.stderr, end='')
            assert run.returncode == 0, f'DVWA {level} parameter-discovery scan failed'
            scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
            artifact_dir = home / 'artifacts' / scan_id
            result = json.loads((artifact_dir / 'result.json').read_text())
            runs = [entry for entry in result.get('wordlist_runs', [])
                    if entry.get('mode') == 'parameter-discovery']
            assert len(runs) == 1 and runs[0].get('id') == 'web-parameter-names', runs
            assert runs[0].get('sha256') == EXPECTED_HASH, runs[0]
            assert runs[0].get('selected') == 1 and runs[0].get('tried') == 1, runs[0]
            assert runs[0].get('matches') == 1, f'expected discovered name parameter at {level}: {runs[0]}'
            for path in artifact_dir.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    assert not any(value.encode() in data for value in session), \
                        f'session persisted in {path.name}'
            findings = {}
            for entry in result['findings']:
                status = entry.get('status', 'unknown')
                findings[status] = findings.get(status, 0) + 1
            rows.append({'level': level, 'scan_id': scan_id, 'status': result['status'],
                         'requests': result['requests'], 'wordlist_run': runs[0],
                         'artifact_dir': str(artifact_dir), 'findings': findings})

    summary = {
        'service': 'dvwa', 'endpoint': '/vulnerabilities/xss_r/', 'parameter': 'name',
        'runs': rows, 'session_leak_check': 'passed',
        'claim': 'parameter-name discovery only; not an XSS verdict',
    }
    output = run_dir / 'summary.json'
    output.write_text(json.dumps(summary, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps(summary, sort_keys=True))
    print(f'DVWA parameter-discovery summary: {output}')


if __name__ == '__main__':
    main()
