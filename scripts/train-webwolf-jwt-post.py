#!/usr/bin/env python3
"""Exercise authenticated, read-only WebWolf JWT decode through Anubis POST."""
import http.cookiejar
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38105'
HOME = BASE + '/WebWolf/home'
ENCODE = BASE + '/WebWolf/jwt/encode'
DECODE = BASE + '/WebWolf/jwt/decode'
USERNAME = os.environ.get('WEBGOAT_LAB_USERNAME', 'admin-webgoat')
PASSWORD = os.environ.get('WEBGOAT_LAB_PASSWORD', 'password')
DUMMY_SECRET = 'anubis-training-only-secret'
HEADER = json.dumps({'alg': 'HS256', 'typ': 'JWT'}, separators=(',', ':'))
PAYLOAD = json.dumps({'sub': 'anubis-training'}, separators=(',', ':'))


def post(opener, url, values):
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(values).encode(),
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
    )
    with opener.open(request, timeout=15) as response:
        return response.status, json.loads(response.read(100_000).decode())


def main():
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-webwolf-jwt-post')
    home = run_dir / 'anubis'
    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/WebWolf/login', data=urllib.parse.urlencode({
        'username': USERNAME, 'password': PASSWORD,
    }).encode(), timeout=15) as response:
        assert '/login' not in response.url, 'WebWolf fixture login failed'
    sessions = [cookie.value for cookie in jar if len(cookie.value) >= 6]
    assert sessions, 'WebWolf authenticated session cookie missing'

    status, encoded = post(opener, ENCODE, {
        'header': HEADER, 'payload': PAYLOAD, 'secretKey': DUMMY_SECRET,
        'jwks': '', 'verificationMode': 'secret',
    })
    assert status == 200 and encoded.get('validToken') and encoded.get('encoded'), \
        'WebWolf harmless local JWT encode control failed'
    token = encoded['encoded']
    status, decoded = post(opener, DECODE, {
        'token': token, 'secretKey': DUMMY_SECRET, 'jwks': '', 'verificationMode': 'secret',
    })
    assert status == 200 and decoded.get('validToken') and decoded.get('payload'), \
        'WebWolf valid JWT decode control failed'
    status, malformed = post(opener, DECODE, {
        'token': 'not-a-jwt', 'secretKey': '', 'jwks': '', 'verificationMode': 'secret',
    })
    assert status == 200 and not malformed.get('validToken'), \
        'WebWolf malformed JWT control did not fail as expected'

    with tempfile.TemporaryDirectory(prefix='anubis-webwolf-jwt-') as temporary:
        temp = Path(temporary)
        cookies = temp / 'cookies.txt'
        jar.save(str(cookies), ignore_discard=True, ignore_expires=True)
        os.chmod(cookies, 0o600)
        request_file = temp / 'requests.json'
        # Only the malformed dummy token is passed to Anubis. `token` is classified
        # as sensitive by the scanner and no signed credential is persisted.
        request_file.write_text(json.dumps([{
            'url': DECODE,
            'method': 'POST',
            'headers': {'Content-Type': ['application/x-www-form-urlencoded']},
            'body': urllib.parse.urlencode({'token': 'not-a-jwt', 'verificationMode': 'secret'}),
        }]))
        os.chmod(request_file, 0o600)
        command = [
            str(ROOT / 'bin' / 'anubis'), '--home', str(home), 'scan', '--no-update',
            '--builtin-only', '--skip-katana', '--skip-nuclei', '--allow-private',
            '--target', BASE + '/WebWolf/', '--seed', HOME, '--cookies-file', str(cookies),
            '--request-file', str(request_file), '--threads', '1', '--rate', '1',
            '--max-pages', '1', '--depth', '0', '--max-requests', '30', '--duration', '60s',
        ]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=80)
        output = run.stdout + run.stderr
        assert not any(secret in output for secret in sessions + [DUMMY_SECRET, token]), \
            'WebWolf session or dummy JWT secret leaked to Anubis output'
        print(run.stdout, end='')
        if run.stderr:
            print(run.stderr, end='')
        assert run.returncode == 0, 'Anubis authenticated WebWolf POST scan failed'
        scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
        artifact_dir = home / 'artifacts' / scan_id
        result = json.loads((artifact_dir / 'result.json').read_text())
        endpoints = [endpoint for endpoint in result.get('endpoints', [])
                     if endpoint.get('method') == 'POST' and endpoint.get('url') == DECODE]
        assert endpoints and endpoints[0].get('status_code') == 200, \
            f'Anubis did not reach authenticated WebWolf POST: {endpoints}'
        assert result.get('requests_by_stage', {}).get('verify', 0) >= 1, \
            'explicit authenticated POST was not accounted in verify stage'
        for path in artifact_dir.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                assert not any(secret.encode() in data for secret in sessions + [DUMMY_SECRET, token]), \
                    f'session or dummy credential persisted in {path.name}'

    summary = {
        'service': 'webwolf', 'scan_id': scan_id, 'status': result['status'],
        'requests': result['requests'], 'requests_by_stage': result.get('requests_by_stage', {}),
        'authenticated_post_status': endpoints[0]['status_code'],
        'jwt_encode_valid_control': True, 'jwt_decode_valid_control': True,
        'jwt_decode_malformed_control': True, 'finding_claim': 'none; transport/access lesson only',
        'session_leak_check': 'passed',
    }
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)
    print(json.dumps(summary, sort_keys=True))
    print(f'WebWolf authenticated POST summary: {summary_path}')


if __name__ == '__main__':
    main()
