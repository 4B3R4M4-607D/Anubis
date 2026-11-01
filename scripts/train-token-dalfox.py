#!/usr/bin/env python3
"""Verify per-request token refresh through Dalfox against local DVWA."""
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


def main():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/login.php', timeout=10) as response:
        login = response.read().decode(errors='replace')
    match = re.search(r'name=[\'"]user_token[\'"]\s+value=[\'"]([^\'"]+)', login)
    assert match, 'DVWA login CSRF token missing'
    form = urllib.parse.urlencode({
        'username': os.environ.get('DVWA_LAB_USER', 'admin'),
        'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
        'Login': 'Login', 'user_token': match.group(1),
    }).encode()
    with opener.open(BASE + '/login.php', data=form, timeout=10) as response:
        assert '/login.php' not in response.url, 'DVWA fixture login failed'

    session_values = [cookie.value for cookie in jar if cookie.name == 'PHPSESSID']
    assert session_values, 'DVWA PHPSESSID missing'
    jar.set_cookie(http.cookiejar.Cookie(
        version=0, name='security', value='low', port=None, port_specified=False,
        domain='127.0.0.1', domain_specified=False, domain_initial_dot=False,
        path='/', path_specified=True, secure=False, expires=None, discard=True,
        comment=None, comment_url=None, rest={'HttpOnly': None}, rfc2109=False))
    def fresh_token():
        with opener.open(BASE + '/security.php', timeout=10) as response:
            page = response.read().decode(errors='replace')
        found = re.search(r'name=[\'"]user_token[\'"]\s+value=[\'"]([^\'"]+)', page)
        assert found, 'DVWA security settings page did not provide a form token'
        return found.group(1)

    initial_token = fresh_token()
    assert initial_token, \
        'DVWA token source page did not provide a form token'
    csrf_values = [initial_token]
    control_token = fresh_token()
    csrf_values.append(control_token)
    values = {'name': '<', 'Submit': 'Submit', 'user_token': control_token}
    with opener.open(ENDPOINT + '?' + urllib.parse.urlencode(values), timeout=10) as response:
        body = response.read().decode(errors='replace')
    assert response.status == 200 and 'Hello <' in body, \
        'DVWA low XSS raw-reflection control failed'

    with tempfile.TemporaryDirectory(prefix='anubis-token-dalfox-') as temporary:
        temp = Path(temporary)
        cookies = temp / 'cookies.txt'
        cookie_jar = http.cookiejar.MozillaCookieJar(str(cookies))
        for cookie in jar:
            cookie_jar.set_cookie(cookie)
        cookie_jar.save(ignore_discard=True, ignore_expires=True)
        os.chmod(cookies, 0o600)
        request_file = temp / 'requests.json'
        request_file.write_text(json.dumps([{
            'url': ENDPOINT + '?name=anubis&Submit=Submit',
            'method': 'GET',
            'token_source_url': BASE + '/security.php',
            'token_field': 'user_token',
            'parameter_fuzzing': {
                'parameter': 'name', 'wordlist': 'parameter-special-chars',
                'candidate_exact': '<', 'verifier': 'dalfox', 'max_candidates': 1,
            },
        }]))
        os.chmod(request_file, 0o600)
        command = [
            str(ROOT / 'bin/anubis'), '--home', str(ROOT / 'anubis-data'), 'scan',
            '--target', BASE, '--allow-private', '--cookies-file', str(cookies),
            '--request-file', str(request_file), '--threads', '1', '--rate', '1',
            '--max-pages', '1', '--depth', '0', '--max-requests', '300',
            '--duration', '3m', '--no-update', '--skip-katana', '--skip-nuclei',
        ]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                             timeout=200)
        output = run.stdout + run.stderr
        assert not any(value in output for value in session_values + csrf_values), \
            'DVWA session/CSRF value leaked to CLI output'
        print(run.stdout, end='')
        if run.stderr:
            print(run.stderr, end='')
        assert run.returncode == 0, 'token-aware Dalfox scan failed'
        scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
        artifact_dir = ROOT / 'anubis-data/artifacts' / scan_id
        result = json.loads((artifact_dir / 'result.json').read_text())
        fuzz_runs = [entry for entry in result.get('wordlist_runs', [])
                     if entry.get('id') == 'parameter-special-chars']
        assert len(fuzz_runs) == 1 and fuzz_runs[0]['tried'] == 1 and \
            fuzz_runs[0]['matches'] == 1, f'DVWA submit-control differential missing: {fuzz_runs}'
        dalfox_requests = result.get('requests_by_tool', {}).get('dalfox', 0)
        assert dalfox_requests >= 4, \
            f'Dalfox did not make multiple token-bound gateway requests: {dalfox_requests}'
        assert result.get('requests_by_stage', {}).get('tool', 0) >= dalfox_requests
        for path in artifact_dir.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                assert not any(value.encode() in data for value in session_values + csrf_values), \
                    f'DVWA session/CSRF value persisted in {path.name}'
        findings = [finding for finding in result.get('findings', [])
                    if finding.get('tool', '').startswith('dalfox/')]
        print('Token-aware Dalfox:', 'gateway requests=', dalfox_requests,
              'Dalfox candidates=', len(findings), 'scan=', scan_id,
              '(live nonce refreshed; low-level XSS route does not enforce it)')


if __name__ == '__main__':
    main()
