#!/usr/bin/env python3
"""Train SecLists parameter discovery on VulnerableApp SQLi positive/patched GETs."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38103'
POSITIVE = BASE + '/VulnerableApp/ErrorBasedSQLInjectionVulnerability/LEVEL_2'
PATCHED = BASE + '/VulnerableApp/UnionBasedSQLInjectionVulnerability/LEVEL_3'
EXPECTED_HASH = '91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f'


def get(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'Anubis-Local-Lab/1.0'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
        return response.status, response.read(200_000).decode(errors='replace')


def main():
    # Validate the lab controls with harmless reads before Anubis begins.
    status, raw = get(POSITIVE + '?' + urllib.parse.urlencode({'id': '1'}))
    assert status == 200 and '"name":"Audi"' in raw, 'VulnerableApp positive id=1 control failed'
    _, injectable = get(POSITIVE + '?' + urllib.parse.urlencode({'id': "1'"}))
    assert 'bad SQL grammar' in injectable or 'SQL statement' in injectable, \
        'VulnerableApp SQLi positive control did not expose its expected error'
    _, patched = get(PATCHED + '?' + urllib.parse.urlencode({'id': "1'"}))
    assert 'bad SQL grammar' not in patched and 'SQL statement' not in patched, \
        'VulnerableApp PreparedStatement control exposed a database error'

    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-vulnerableapp-parameter-pair')
    home = run_dir / 'anubis'
    (home / 'wordlists').mkdir(parents=True, mode=0o700)
    source = ROOT / 'anubis-data' / 'wordlists'
    for filename in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
        source_path = source / filename
        assert source_path.is_file(), f'missing installed pinned SecLists file: {filename}'
        destination = home / 'wordlists' / filename
        shutil.copyfile(source_path, destination)
        destination.chmod(0o600)

    request_specs = []
    for endpoint in (POSITIVE, PATCHED):
        # The harmless ignored control query leaves `id` available for discovery.
        request_specs.append({
            'url': endpoint + '?anubis_control=1',
            'method': 'GET',
            'parameter_discovery': {
                'wordlist': 'web-parameter-names',
                'candidate_exact': 'id',
                'candidate_value': '1',
                'max_candidates': 1,
            },
        })

    request_file = run_dir / 'requests.json'
    request_file.write_text(json.dumps(request_specs))
    request_file.chmod(0o600)
    command = [
        str(ROOT / 'bin' / 'anubis'), '--home', str(home), 'scan', '--no-update',
        '--builtin-only', '--skip-katana', '--skip-nuclei', '--allow-private',
        '--target', BASE, '--seed', POSITIVE, '--request-file', str(request_file),
        '--threads', '1', '--rate', '2', '--max-pages', '1', '--depth', '0',
        '--max-requests', '120', '--duration', '90s',
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=100)
    print(result.stdout, end='')
    if result.stderr:
        print(result.stderr, end='')
    assert result.returncode == 0, 'VulnerableApp parameter discovery scan failed'
    scan_id = result.stdout.split('Scan ', 1)[1].split()[0]
    artifact_dir = home / 'artifacts' / scan_id
    data = json.loads((artifact_dir / 'result.json').read_text())
    assert data['requests'] <= 120, 'scan exceeded its explicit request budget'
    assert not any(secret in result.stdout + result.stderr for secret in ("1'",)), \
        'control probe unexpectedly leaked in CLI output'

    discoveries = [entry for entry in data.get('wordlist_runs', [])
                   if entry.get('mode') == 'parameter-discovery']
    assert len(discoveries) == 2, f'expected two endpoint-specific discovery records: {discoveries}'
    assert all(entry.get('sha256') == EXPECTED_HASH and entry.get('tried') == 1
               for entry in discoveries), 'pinned list provenance/accounting missing'
    observations = [entry for entry in data.get('endpoints', [])
                    if entry.get('source') == 'wordlist:web-parameter-names']
    assert len(observations) == 2 and all('id=%5BANUBIS_VALUE%5D' in x.get('url', '')
                                          for x in observations), \
        f'expected selected id observation on each endpoint: {observations}'
    verified_positive = [finding for finding in data.get('findings', [])
                         if finding.get('url', '').startswith(POSITIVE + '?') and finding.get('parameter') == 'id'
                         and finding.get('status') == 'verified'
                         and 'SQL injection' in finding.get('title', '')]
    patched_sql = [finding for finding in data.get('findings', [])
                   if finding.get('url', '').startswith(PATCHED + '?') and 'SQL injection' in finding.get('title', '')
                   and finding.get('status') in ('potential', 'verified')]
    assert verified_positive, 'deterministic SQLi verifier did not reproduce VulnerableApp positive'
    assert not patched_sql, f'prepared control generated SQLi lead/finding: {patched_sql}'

    # Both endpoints are JSON APIs; the unsafe one answers plain text (JSON body)
    # for valid values and an HTML error page for a SQL error, the prepared one
    # answers application/json.
    content_types = sorted({entry.get('content_type', '') for entry in data.get('endpoints', [])
                            if entry.get('source') == 'request-file'})
    assert any('json' in value.lower() for value in content_types), \
        f'JSON API content type was not recorded: {content_types}'
    # A reachable JSON API must never promote an echo to a vulnerability. HTML
    # error-page reflection stays a lead, JSON echo stays an observation.
    json_echo_promoted = [finding for finding in data.get('findings', [])
                          if 'JSON request input reflection' == finding.get('title')
                          and finding.get('status') != 'observation']
    assert not json_echo_promoted, f'JSON echo was promoted beyond an observation: {json_echo_promoted}'
    reflections = [finding for finding in data.get('findings', [])
                   if 'reflection' in finding.get('title', '').lower()]

    summary = {
        'service': 'vulnerableapp', 'scan_id': scan_id, 'status': data['status'],
        'requests': data['requests'], 'requests_by_stage': data.get('requests_by_stage', {}),
        'parameter_discovery': discoveries,
        'positive_sql_findings': [{'title': f['title'], 'status': f['status'], 'parameter': f.get('parameter')}
                                  for f in verified_positive],
        'patched_sql_findings': len(patched_sql),
        'api_content_types': content_types,
        'api_reflection_findings': [{'title': f['title'], 'status': f['status'], 'url': f['url'][:90]}
                                     for f in reflections],
        'json_echo_promoted': len(json_echo_promoted),
        'control': 'LEVEL_2 raw SQL error vs UnionBasedSQLInjectionVulnerability LEVEL_3 prepared query',
        'note': 'the unsafe endpoint answers an HTML error page for marker probes because Anubis sends a browser-like Accept header; that reflection stays a potential lead',
    }
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    summary_path.chmod(0o600)
    print(json.dumps(summary, sort_keys=True))
    print(f'VulnerableApp parameter pair summary: {summary_path}')


if __name__ == '__main__':
    main()
