#!/usr/bin/env python3
"""Paired authenticated DVWA XSS reflection controls with fresh CSRF tokens."""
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


def get_form_token(opener):
    with opener.open(ENDPOINT, timeout=10) as response:
        body = response.read().decode(errors='replace')
    match = re.search(r'name=[\'"]user_token[\'"]\s+value=[\'"]([^\'"]+)', body)
    assert match, 'DVWA XSS page did not provide user_token'
    return match.group(1)


def main():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/login.php', timeout=10) as response:
        login_page = response.read().decode(errors='replace')
    match = re.search(r'name=[\'"]user_token[\'"]\s+value=[\'"]([^\'"]+)', login_page)
    assert match, 'DVWA login token not found'
    login_data = urllib.parse.urlencode({
        'username': os.environ.get('DVWA_LAB_USER', 'admin'),
        'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
        'Login': 'Login', 'user_token': match.group(1),
    }).encode()
    with opener.open(BASE + '/login.php', data=login_data, timeout=10) as response:
        assert '/login.php' not in response.url, 'DVWA fixture login failed'
    session = [cookie.value for cookie in jar if cookie.name == 'PHPSESSID']
    assert session, 'DVWA PHPSESSID missing'

    for level in ('low', 'impossible'):
        cookie = '; '.join(c.name + '=' + c.value for c in jar if c.name not in ('security',))
        cookie += '; security=' + level
        token = get_form_token(opener)
        control_url = ENDPOINT + '?' + urllib.parse.urlencode(
            {'name': '<', 'Submit': 'Submit', 'user_token': token})
        req = urllib.request.Request(control_url, headers={'Cookie': cookie})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as response:
            body = response.read().decode(errors='replace')
        if level == 'low':
            assert 'Hello <' in body, 'DVWA low raw reflection control failed'
        else:
            assert 'Hello &lt;' in body, 'DVWA impossible escaped-output control failed'

        with tempfile.TemporaryDirectory(prefix='anubis-dvwa-xss-') as temporary:
            temp = Path(temporary)
            headers = temp / 'headers.txt'
            headers.write_text('Cookie: ' + cookie + '\n')
            os.chmod(headers, 0o600)
            request_file = temp / 'requests.json'
            request_spec = {
                'url': ENDPOINT + '?name=anubis&Submit=Submit',
                'method': 'GET',
                'parameter_fuzzing': {
                    'parameter': 'name', 'wordlist': 'parameter-special-chars',
                    'candidate_exact': '<', 'verifier': 'none', 'max_candidates': 1,
                },
            }
            if level == 'impossible':
                request_spec['token_source_url'] = ENDPOINT
                request_spec['token_field'] = 'user_token'
            request_file.write_text(json.dumps([request_spec]))
            command = [str(ROOT / 'bin/anubis'), '--home', str(ROOT / 'anubis-data'),
                       'scan', '--target', BASE, '--allow-private', '--headers-file', str(headers),
                       '--request-file', str(request_file), '--threads', '1', '--rate', '1',
                       '--max-pages', '1', '--depth', '0', '--max-requests', '50',
                       '--duration', '90s', '--no-update', '--builtin-only']
            run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=100)
            output = run.stdout + run.stderr
            assert not any(value in output for value in session), 'session leaked to CLI output'
            print(run.stdout, end='')
            if run.stderr:
                print(run.stderr, end='')
            assert run.returncode == 0, 'Anubis scan failed at DVWA ' + level
            scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
            artifact_dir = ROOT / 'anubis-data/artifacts' / scan_id
            result = json.loads((artifact_dir / 'result.json').read_text())
            fuzz_runs = [entry for entry in result.get('wordlist_runs', [])
                         if entry['id'] == 'parameter-special-chars']
            assert len(fuzz_runs) == 1 and fuzz_runs[0]['tried'] == 1, \
                f'parameter fuzz coverage missing at DVWA {level}'
            expected_matches = 1 if level == 'low' else 0
            assert fuzz_runs[0]['matches'] == expected_matches, \
                f'expected {expected_matches} leads at DVWA {level}: {fuzz_runs[0]}'
            for path in artifact_dir.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    assert not any(value.encode() in data for value in session), \
                        'session persisted in ' + str(path)
            print('DVWA XSS control:', level, 'matches=', fuzz_runs[0]['matches'], 'scan=', scan_id)


if __name__ == '__main__':
    main()
