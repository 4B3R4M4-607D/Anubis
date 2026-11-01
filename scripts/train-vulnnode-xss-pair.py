#!/usr/bin/env python3
"""Train bounded authenticated POST reflection checks on local VulnNodeApp."""
import http.cookiejar
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38107'
PAYLOAD = '<svg/onload=alert(1)>'


def main():
    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    with opener.open(BASE + '/?default=English', timeout=10):
        pass
    body = urllib.parse.urlencode({
        'username': 'fixture@example.invalid',
        'password': 'labpass',
    }).encode()
    with opener.open(BASE + '/?default=English', data=body, timeout=10) as response:
        assert 'Anubis Local Fixture' in response.read().decode(errors='replace'), \
            'VulnNodeApp fixture login failed'

    secrets = [cookie.value for cookie in jar if len(cookie.value) >= 6]
    assert secrets, 'VulnNodeApp session cookie missing'
    for path, expected, label in (
            ('/reflected-xss?default=English', PAYLOAD, 'raw reflection'),
            ('/xss-exercise?default=English', 'nload=alert(1)>', 'filtered control')):
        post = urllib.request.Request(
            BASE + path,
            data=urllib.parse.urlencode({'username': PAYLOAD}).encode(),
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        with opener.open(post, timeout=10) as response:
            html = response.read().decode(errors='replace')
        assert expected in html, f'VulnNodeApp {label} control failed'
        if label == 'filtered control':
            assert PAYLOAD not in html, 'sanitized control reflected the active markup'

    with tempfile.TemporaryDirectory(prefix='anubis-vulnnode-xss-') as temporary:
        temp = Path(temporary)
        cookies = temp / 'cookies.txt'
        jar.save(str(cookies), ignore_discard=True, ignore_expires=True)
        os.chmod(cookies, 0o600)
        command = [
            str(ROOT / 'bin/anubis'), '--home', str(ROOT / 'anubis-data'), 'scan',
            '--target', BASE, '--allow-private', '--cookies-file', str(cookies),
            '--seed', BASE + '/reflected-xss?default=English',
            '--seed', BASE + '/xss-exercise?default=English',
            '--post-form', BASE + '/reflected-xss?default=English',
            '--post-form', BASE + '/xss-exercise?default=English',
            '--threads', '1', '--rate', '1', '--max-pages', '4', '--depth', '1',
            '--max-requests', '60', '--duration', '2m', '--no-update',
            '--skip-katana', '--skip-nuclei',
        ]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                             timeout=150)
        output = run.stdout + run.stderr
        assert not any(secret in output for secret in secrets), \
            'session cookie leaked to CLI output'
        print(run.stdout, end='')
        if run.stderr:
            print(run.stderr, end='')
        assert run.returncode == 0, 'Anubis local POST XSS scan failed'
        scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
        artifact_dir = ROOT / 'anubis-data/artifacts' / scan_id
        result = json.loads((artifact_dir / 'result.json').read_text())
        reflected = [finding for finding in result.get('findings', [])
                     if finding.get('title') == 'Unescaped POST HTML input reflection']
        positive = [finding for finding in reflected
                    if '/reflected-xss?' in finding.get('url', '')]
        negative = [finding for finding in reflected
                    if '/xss-exercise?' in finding.get('url', '')]
        assert positive, f'raw POST reflection was not detected: {reflected}'
        assert not negative, f'filtered endpoint produced a false lead: {negative}'
        surfaces = [surface for surface in result.get('surfaces', [])
                    if surface.get('method') == 'POST']
        for route in ('/reflected-xss?', '/xss-exercise?'):
            assert any(route in surface.get('url', '') and surface.get('eligible')
                       for surface in surfaces), \
                f'authorized POST form not inventoried as eligible: {route}'
        assert any('/update-profile?' in surface.get('url', '') and
                   not surface.get('eligible') for surface in surfaces), \
            'unapproved profile update unexpectedly became eligible'
        assert result.get('requests_by_stage', {}).get('verify', 0) > 0, \
            'Anubis did not execute its built-in POST checks'
        for path in artifact_dir.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                assert not any(secret.encode() in data for secret in secrets), \
                    f'session cookie persisted in {path.name}'
        print('VulnNodeApp POST XSS pair:',
              'raw leads=', len(positive), 'filtered leads=', len(negative),
              'scan=', scan_id)


if __name__ == '__main__':
    main()
