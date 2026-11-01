#!/usr/bin/env python3
"""Exercise the pinned SecLists XSS lead corpus against local DVWA controls."""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38102'
ENDPOINT = BASE + '/vulnerabilities/xss_r/'
TOKEN_SOURCE = BASE + '/security.php'


def token(opener):
    with opener.open(TOKEN_SOURCE, timeout=10) as response:
        page = response.read().decode(errors='replace')
    match = re.search(r'name=[\'\"]user_token[\'\"]\s+value=[\'\"]([^\'\"]+)', page)
    assert match, 'DVWA security page did not expose user_token'
    return match.group(1)


def main():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/login.php', timeout=10) as response:
        login = response.read().decode(errors='replace')
    match = re.search(r'name=[\'\"]user_token[\'\"]\s+value=[\'\"]([^\'\"]+)', login)
    assert match, 'DVWA login token missing'
    login_body = urllib.parse.urlencode({
        'username': os.environ.get('DVWA_LAB_USER', 'admin'),
        'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
        'Login': 'Login', 'user_token': match.group(1),
    }).encode()
    with opener.open(BASE + '/login.php', data=login_body, timeout=10) as response:
        assert '/login.php' not in response.url, 'DVWA fixture login failed'
    sessions = [cookie.value for cookie in jar if cookie.name == 'PHPSESSID']
    assert sessions, 'DVWA session cookie missing'

    for level in ('low', 'impossible'):
        jar.set_cookie(http.cookiejar.Cookie(
            version=0, name='security', value=level, port=None, port_specified=False,
            domain='127.0.0.1', domain_specified=False, domain_initial_dot=False,
            path='/', path_specified=True, secure=False, expires=None, discard=True,
            comment=None, comment_url=None, rest={}, rfc2109=False))
        current_token = token(opener)
        query = urllib.parse.urlencode({
            'name': 'anubis-training', 'Submit': 'Submit', 'user_token': current_token,
        })
        with opener.open(ENDPOINT + '?' + query, timeout=10) as response:
            direct = response.read().decode(errors='replace')
        expected = 'Hello anubis-training' if level == 'low' else 'Hello'
        assert expected in direct, f'DVWA {level} direct control did not behave as expected'

        cookie_header = '; '.join(f'{cookie.name}={cookie.value}' for cookie in jar)
        csrf_values = [current_token]
        with tempfile.TemporaryDirectory(prefix='anubis-seclists-xss-') as temporary:
            temp = Path(temporary)
            headers = temp / 'headers.txt'
            headers.write_text('Cookie: ' + cookie_header + '\n')
            os.chmod(headers, 0o600)
            request_file = temp / 'requests.json'
            request_file.write_text(json.dumps([{
                'url': ENDPOINT + '?name=anubis&Submit=Submit',
                'method': 'GET',
                'token_source_url': TOKEN_SOURCE,
                'token_field': 'user_token',
                'xss_payload_fuzzing': {
                    'parameter': 'name', 'wordlist': 'xss-polyglot-ultimate',
                    'verifier': 'dalfox', 'max_candidates': 1,
                },
            }]))
            os.chmod(request_file, 0o600)
            command = [
                str(ROOT / 'bin/anubis'), '--home', str(ROOT / 'anubis-data'), 'scan',
                '--target', BASE, '--allow-private', '--headers-file', str(headers),
                '--request-file', str(request_file), '--threads', '1', '--rate', '1',
                '--max-pages', '1', '--depth', '0', '--max-requests', '120',
                '--duration', '180s', '--no-update', '--skip-katana', '--skip-nuclei',
            ]
            run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=200)
            output = run.stdout + run.stderr
            assert not any(secret in output for secret in sessions + csrf_values), \
                'session or token leaked to CLI output'
            print(run.stdout, end='')
            if run.stderr:
                print(run.stderr, end='')
            assert run.returncode == 0, f'Anubis scan failed at DVWA {level}'
            scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
            artifact_dir = ROOT / 'anubis-data/artifacts' / scan_id
            result = json.loads((artifact_dir / 'result.json').read_text())
            runs = [entry for entry in result.get('wordlist_runs', [])
                    if entry.get('id') == 'xss-polyglot-ultimate']
            assert len(runs) == 1 and runs[0].get('tried') == 1, \
                f'XSS corpus accounting missing at DVWA {level}: {runs}'
            expected_matches = 1 if level == 'low' else 0
            assert runs[0].get('matches') == expected_matches, \
                f'expected {expected_matches} leads at DVWA {level}: {runs[0]}'
            dalfox_requests = result.get('requests_by_tool', {}).get('dalfox', 0)
            if level == 'low':
                assert dalfox_requests > 0, 'stable raw reflection did not reach Dalfox'
            else:
                assert dalfox_requests == 0, 'escaped patched control unexpectedly ran Dalfox'
            for path in artifact_dir.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    assert not any(secret.encode() in data for secret in sessions + csrf_values), \
                        f'session or token persisted in {path.name}'
            print('SecLists XSS DVWA control:', level, 'matches=', runs[0]['matches'],
                  'Dalfox requests=', dalfox_requests, 'scan=', scan_id)


if __name__ == '__main__':
    main()
