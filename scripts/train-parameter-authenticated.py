#!/usr/bin/env python3
"""Exercise known authenticated GET parameter controls in three local labs.

Fixture login happens in this harness. Anubis only receives a temporary Netscape
cookie jar and runs bounded, explicit request-file lessons.
"""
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
EXPECTED_HASH = '91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f'
CASES = [
    ('dvwa', 38102, '/vulnerabilities/sqli/', 'dvwa', 'id'),
    ('bwapp', 38106, '/sqli_1.php', 'bwapp', 'title'),
    ('vulnnodeapp', 38107, '/error-based-sqli', 'node', 'id'),
]


def session(base, kind, cookie_path):
    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    if kind == 'dvwa':
        with opener.open(base + '/login.php', timeout=10) as response:
            html = response.read().decode(errors='replace')
        match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)", html)
        assert match, 'DVWA login token missing'
        body = urllib.parse.urlencode({
            'username': 'admin', 'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
            'Login': 'Login', 'user_token': match.group(1),
        }).encode()
        with opener.open(base + '/login.php', data=body, timeout=10) as response:
            assert '/login.php' not in response.url, 'DVWA fixture login failed'
    elif kind == 'bwapp':
        body = urllib.parse.urlencode({'login': 'bee', 'password': 'bug', 'security_level': '0', 'form': 'submit'}).encode()
        with opener.open(base + '/login.php', data=body, timeout=10) as response:
            assert '/portal.php' in response.url, 'bWAPP fixture login failed'
    else:
        with opener.open(base + '/?default=English', timeout=10):
            pass
        body = urllib.parse.urlencode({'username': 'fixture@example.invalid', 'password': 'labpass'}).encode()
        with opener.open(base + '/?default=English', data=body, timeout=10) as response:
            assert 'Anubis Local Fixture' in response.read().decode(errors='replace'), 'VulnNodeApp fixture login failed'
    jar.save(str(cookie_path), ignore_discard=True, ignore_expires=True)
    os.chmod(cookie_path, 0o600)
    if kind == 'dvwa':
        with cookie_path.open('a') as output:
            output.write('127.0.0.1\tFALSE\t/\tFALSE\t0\tsecurity\t' + os.environ.get('ANUBIS_DVWA_SECURITY', 'low') + '\n')
    secrets = [cookie.value for cookie in jar if len(cookie.value) >= 6]
    return secrets


def main():
    source = ROOT / 'anubis-data' / 'wordlists'
    for filename in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
        assert (source / filename).is_file(), f'missing pinned SecLists source: {filename}'
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-auth-parameter-discovery')
    run_dir.mkdir(parents=True, mode=0o700)
    results = []
    for name, port, path, kind, parameter in CASES:
        base = f'http://127.0.0.1:{port}'
        app_home = run_dir / name
        (app_home / 'wordlists').mkdir(parents=True, mode=0o700)
        for filename in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
            destination = app_home / 'wordlists' / filename
            shutil.copyfile(source / filename, destination)
            os.chmod(destination, 0o600)
        with tempfile.TemporaryDirectory(prefix='anubis-auth-parameter-') as temporary:
            temp = Path(temporary)
            cookies = temp / 'cookies.txt'
            secrets = session(base, kind, cookies)
            requests_file = temp / 'requests.json'
            request_url = base + path
            if kind == 'dvwa':
                request_url += '?Submit=Submit'
            elif kind == 'node':
                request_url += '?default=English'
            discovery = {
                'wordlist': 'web-parameter-names',
                'candidate_exact': parameter,
                'max_candidates': 1,
            }
            if parameter == 'id':
                discovery['candidate_value'] = '1'
            requests_file.write_text(json.dumps([{
                'url': request_url,
                'method': 'GET',
                'parameter_discovery': discovery,
            }]))
            os.chmod(requests_file, 0o600)
            command = [
                str(ROOT / 'bin' / 'anubis'), '--home', str(app_home), 'scan',
                '--no-update', '--builtin-only', '--allow-private', '--skip-katana',
                '--target', base, '--seed', base + path, '--cookies-file', str(cookies),
                '--request-file', str(requests_file), '--threads', '1', '--rate', '2',
                '--max-pages', '1', '--depth', '0', '--max-requests', '80', '--duration', '60s',
            ]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=70)
            combined = result.stdout + result.stderr
            assert not any(secret in combined for secret in secrets), f'{name}: session cookie leaked to CLI output'
            if result.returncode:
                raise SystemExit(f'{name} authenticated parameter lesson failed: {combined}')
        artifacts = sorted((app_home / 'artifacts').glob('*/result.json'), key=lambda item: item.stat().st_mtime, reverse=True)
        assert artifacts, f'{name}: result artifact missing'
        data = json.loads(artifacts[0].read_text())
        assert all(not any(secret.encode() in artifact.read_bytes() for secret in secrets)
                   for artifact in (app_home / 'artifacts').rglob('*') if artifact.is_file()), f'{name}: cookie leaked to artifacts'
        wordlists = [entry for entry in data.get('wordlist_runs', []) if entry.get('mode') == 'parameter-discovery']
        assert len(wordlists) == 1 and wordlists[0]['sha256'] == EXPECTED_HASH, f'{name}: pinned list accounting missing'
        assert wordlists[0]['selected'] == 1 and wordlists[0]['tried'] == 1 and wordlists[0]['untried'] == 0, f'{name}: selected candidate not fully accounted'
        observations = [endpoint['url'] for endpoint in data['endpoints'] if endpoint.get('source') == 'wordlist:web-parameter-names']
        verified = [finding for finding in data.get('findings', []) if finding.get('status') == 'verified' and 'SQL injection' in finding.get('title', '') and finding.get('parameter') == parameter]
        assert observations, f'{name}: parameter positive control was not discovered'
        row = {
            'service': name, 'scan_id': data['id'], 'requests': data['requests'],
            'requests_by_stage': data.get('requests_by_stage', {}),
            'parameter_discovery': wordlists[0], 'parameter_observations': observations,
            'verified_sqli': [{'title': f['title'], 'parameter': f.get('parameter'), 'severity': f['severity']} for f in verified],
            'verifier_status': 'confirmed' if verified else 'not-confirmed; operator/lab follow-up needed',
            'status': data['status'],
        }
        results.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
    summary = run_dir / 'summary.json'
    summary.write_text(json.dumps(results, indent=2) + '\n')
    os.chmod(summary, 0o600)
    print(f'Authenticated parameter summary: {summary}', flush=True)


if __name__ == '__main__':
    main()
