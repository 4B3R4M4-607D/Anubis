#!/usr/bin/env python3
"""Bounded integrated scanner replay over the seven loopback Docker labs.

External network scanners use Anubis's scoped gateway and local pinned templates.
No dependency/template update is performed. This is training evidence, not a clean
security result or an external assessment.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT / 'anubis-data' / 'managed-lab'
RUN = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-tools-seven')
RUN.mkdir(parents=True, mode=0o700)
APPS = [
    ('juice-shop', 38101, '/', None, None),
    ('dvwa', 38102, '/', 'dvwa', '/vulnerabilities/xss_r/?name=anubis'),
    ('vulnerableapp', 38103, '/VulnerableApp/', None, '/VulnerableApp/sitemap.xml'),
    ('webgoat', 38104, '/WebGoat/', 'webgoat', '/WebGoat/start.mvc'),
    ('webwolf', 38105, '/WebWolf/', 'webwolf', '/WebWolf/home'),
    ('bwapp', 38106, '/', 'bwapp', '/xss_get.php?firstname=anubis&lastname=probe&form=submit'),
    ('vulnnodeapp', 38107, '/', 'node', '/error-based-sqli?id=1'),
]
TRAIN_ONLY = os.environ.get('ANUBIS_TRAIN_ONLY', '')
if TRAIN_ONLY and TRAIN_ONLY not in {app[0] for app in APPS}:
    raise SystemExit(f'unknown ANUBIS_TRAIN_ONLY app: {TRAIN_ONLY}')


def login(name, base, temp):
    jar = http.cookiejar.MozillaCookieJar()
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    if name == 'dvwa':
        with client.open(base + '/login.php', timeout=10) as response:
            html = response.read().decode(errors='replace')
        token = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)", html).group(1)
        route = '/login.php'
        form = {'username': 'admin', 'password': os.environ.get('DVWA_LAB_PASSWORD', 'password'),
                'Login': 'Login', 'user_token': token}
    elif name in ('webgoat', 'webwolf'):
        app = 'WebGoat' if name == 'webgoat' else 'WebWolf'
        route = f'/{app}/login'
        form = {'username': os.environ.get('WEBGOAT_LAB_USERNAME', 'admin-webgoat'),
                'password': os.environ.get('WEBGOAT_LAB_PASSWORD', 'password')}
    elif name == 'bwapp':
        route = '/login.php'
        form = {'login': 'bee', 'password': 'bug', 'security_level': '0', 'form': 'submit'}
    else:
        route = '/?default=English'
        form = {'username': 'fixture@example.invalid', 'password': 'labpass'}
    with client.open(base + route, data=urllib.parse.urlencode(form).encode(), timeout=15) as response:
        body = response.read().decode(errors='replace')
        if name == 'dvwa':
            assert '/login.php' not in response.url, 'DVWA fixture login failed'
        elif name in ('webgoat', 'webwolf'):
            assert '/login' not in response.url, f'{name} fixture login failed'
        elif name == 'bwapp':
            assert '/portal.php' in response.url, 'bWAPP fixture login failed'
        else:
            assert 'Anubis Local Fixture' in body, 'VulnNodeApp fixture login failed'
    cookie_file = temp / 'cookies.txt'
    jar.save(str(cookie_file), ignore_discard=True)
    os.chmod(cookie_file, 0o600)
    if name == 'dvwa':
        with cookie_file.open('a') as output:
            output.write('127.0.0.1\tFALSE\t/\tFALSE\t0\tsecurity\tlow\n')
    secrets = [cookie.value for cookie in jar if len(cookie.value) >= 6]
    return cookie_file, secrets


rows = []
for name, port, scope_path, auth, seed_path in APPS:
    if TRAIN_ONLY and name != TRAIN_ONLY:
        continue
    base = f'http://127.0.0.1:{port}'
    command = [
        str(ROOT / 'bin' / 'anubis'), '--home', str(HOME), 'scan',
        '--target', base + scope_path, '--allow-private', '--no-update',
        '--robots', '--sitemap', '--threads', '1', '--rate', '1',
        '--max-pages', '8', '--depth', '2', '--max-requests', '90', '--duration', '180s',
    ]
    with tempfile.TemporaryDirectory(prefix='anubis-tools-seven-') as temporary:
        if auth:
            cookie_file, secrets = login(auth, base, Path(temporary))
            command += ['--cookies-file', str(cookie_file)]
        else:
            secrets = []
        if seed_path:
            command += ['--seed', base + seed_path]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=210)
        combined = run.stdout + run.stderr
        if any(secret in combined for secret in secrets):
            raise SystemExit(f'{name}: session cookie leaked to CLI output')
    if run.returncode:
        raise SystemExit(f'{name} scan failed:\n{run.stdout[-1500:]}\n{run.stderr[-1500:]}')
    scan_match = re.search(r'\bScan ([0-9a-f]{24}) \[', combined)
    if not scan_match:
        raise SystemExit(f'{name}: scan ID missing from CLI output')
    artifact_dir = HOME / 'artifacts' / scan_match.group(1)
    result = json.loads((artifact_dir / 'result.json').read_text())
    for artifact in artifact_dir.rglob('*'):
        if artifact.is_file() and 'toolchain' not in artifact.parts and any(
                secret.encode() in artifact.read_bytes() for secret in secrets):
            raise SystemExit(f'{name}: session cookie persisted in {artifact.name}')
    if result.get('requests', 0) > 90:
        raise SystemExit(f'{name}: scanner exceeded the 90-request global cap')
    tool_runs = result.get('tool_runs', [])
    tool_stages = result.get('tool_stages', [])
    for tool_run in tool_runs:
        if tool_run.get('name') == 'nuclei' and not re.fullmatch(r'[0-9a-f]{64}', tool_run.get('template_sha256', '')):
            raise SystemExit(f'{name}: Nuclei execution missing template SHA-256 provenance')
    rows.append({
        'app': name,
        'scan_id': result['id'],
        'status': result['status'],
        'requests': result['requests'],
        'requests_by_stage': result.get('requests_by_stage', {}),
        'tools': result.get('toolchain', {}),
        'tool_runs': tool_runs,
        'tool_stages': [{'name': item.get('name'), 'status': item.get('status'),
                         'input_count': item.get('input_count', 0)} for item in tool_stages],
        'findings_by_status': {
            status: sum(finding.get('status') == status for finding in result.get('findings', []))
            for status in ('verified', 'potential', 'observation')
        },
        'issue_stages': sorted({issue.get('stage', '') for issue in result.get('issues', [])}),
    })
    print(json.dumps(rows[-1], sort_keys=True), flush=True)

if not TRAIN_ONLY and len(rows) != len(APPS):
    raise SystemExit(f'full replay expected {len(APPS)} apps, got {len(rows)}')

summary = {
    'apps_scanned': len(rows),
    'apps': rows,
    'profile': {'threads': 1, 'rate_per_second': 1, 'global_request_cap_per_app': 90,
                'max_pages': 8, 'depth': 2, 'tool_updates': False},
    'scope': '127.0.0.1 Docker labs only',
    'interpretation': 'partial coverage is not a clean result; findings require operator reproduction',
}
summary_path = RUN / 'summary.json'
summary_path.write_text(json.dumps(summary, indent=2) + '\n')
summary_path.chmod(0o600)
print(f'Summary: {summary_path}', flush=True)
