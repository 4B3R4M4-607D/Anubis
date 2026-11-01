#!/usr/bin/env python3
"""Authenticated, one-parameter SecLists-to-Dalfox lesson on local bWAPP."""
import http.cookiejar
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38106'


def main():
    with tempfile.TemporaryDirectory(prefix='anubis-dalfox-training-') as temporary:
        temp = Path(temporary)
        jar = http.cookiejar.MozillaCookieJar()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
        with opener.open(BASE + '/login.php', timeout=10):
            pass
        form = {'login': 'bee', 'password': os.environ.get('BWAPP_LAB_PASSWORD', 'bug'),
                'security_level': '0', 'form': 'submit'}
        with opener.open(BASE + '/login.php',
                         data=urllib.parse.urlencode(form).encode(), timeout=10) as response:
            assert '/portal.php' in response.url, 'bWAPP fixture login failed'

        cookie_file = temp / 'cookies.txt'
        jar.save(str(cookie_file), ignore_discard=True)
        os.chmod(cookie_file, 0o600)
        request_file = temp / 'requests.json'
        request_file.write_text(json.dumps([{
            'url': BASE + '/xss_get.php?firstname=anubis&lastname=probe&form=submit',
            'method': 'GET',
            'parameter_fuzzing': {
                'parameter': 'firstname', 'wordlist': 'parameter-special-chars',
                'candidate_exact': '<', 'verifier': 'dalfox', 'max_candidates': 1,
            },
        }]))
        command = [str(ROOT / 'bin/anubis'), '--home', str(ROOT / 'anubis-data'),
                   'scan', '--target', BASE, '--allow-private',
                   '--cookies-file', str(cookie_file), '--request-file', str(request_file),
                   '--threads', '1', '--rate', '1', '--max-pages', '1', '--depth', '0',
                   '--max-requests', '120', '--duration', '2m', '--no-update',
                   '--skip-nuclei', '--skip-katana']
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=140)
        output = run.stdout + run.stderr
        secrets = [cookie.value for cookie in jar if len(cookie.value) >= 6]
        assert not any(secret in output for secret in secrets), 'session cookie leaked to CLI'
        print(run.stdout, end='')
        if run.stderr:
            print(run.stderr, end='')
        assert run.returncode == 0, 'Anubis scan failed'
        scan_id = run.stdout.split('Scan ', 1)[1].split()[0]
        artifact_dir = ROOT / 'anubis-data/artifacts' / scan_id
        result_path = artifact_dir / 'result.json'
        assert result_path.is_file(), 'scan result missing'
        result = json.loads(result_path.read_text())
        fuzz_runs = [run for run in result.get('wordlist_runs', [])
                     if run['id'] == 'parameter-special-chars']
        assert len(fuzz_runs) == 1 and fuzz_runs[0]['tried'] == 1 and fuzz_runs[0]['matches'] == 1
        dalfox = [finding for finding in result['findings']
                  if finding.get('tool', '').startswith('dalfox/')]
        assert dalfox and all(finding.get('parameter') == 'firstname' for finding in dalfox), \
            f'Dalfox did not stay on the selected parameter: {dalfox}'
        assert result.get('requests_by_tool', {}).get('dalfox', 0) > 0, \
            'Dalfox did not pass through Anubis gateway'
        for path in artifact_dir.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                assert not any(secret.encode() in data for secret in secrets), \
                    f'session cookie persisted in {path.name}'
        print('Dalfox selected parameter:', ', '.join(sorted({f['parameter'] for f in dalfox})))
        print('Dalfox gateway requests:', result['requests_by_tool']['dalfox'])


if __name__ == '__main__':
    main()
