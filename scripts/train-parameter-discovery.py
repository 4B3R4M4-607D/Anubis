#!/usr/bin/env python3
"""Run a bounded GET parameter discovery lesson against the seven loopback labs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
APPS = [
    ('juice-shop', 38101, '/'),
    ('dvwa', 38102, '/'),
    ('vulnerableapp', 38103, '/VulnerableApp/'),
    ('webgoat', 38104, '/WebGoat/'),
    ('webwolf', 38105, '/WebWolf/'),
    ('bwapp', 38106, '/'),
    ('vulnnodeapp', 38107, '/'),
]
EXPECTED_HASH = '91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f'


def main():
    source = ROOT / 'anubis-data' / 'wordlists'
    for name in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
        assert (source / name).is_file(), f'missing installed pinned SecLists file: {name}'
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-parameter-discovery')
    run_dir.mkdir(parents=True, mode=0o700)
    summary = []
    for name, port, path in APPS:
        base = f'http://127.0.0.1:{port}'
        request_path = '/rest/products/search' if name == 'juice-shop' else path
        app_home = run_dir / name
        (app_home / 'wordlists').mkdir(parents=True, mode=0o700)
        for filename in ('web-parameter-names.txt', 'SecLists-LICENSE.txt'):
            destination = app_home / 'wordlists' / filename
            shutil.copyfile(source / filename, destination)
            os.chmod(destination, 0o600)
        request = [{
            'url': base + path,
            'method': 'GET',
            'parameter_discovery': {
                'wordlist': 'web-parameter-names',
                'candidate_contains': 'Search',
                'max_candidates': 3,
            },
        }]
        request[0]['url'] = base + request_path
        if name == 'juice-shop':
            request[0]['parameter_discovery'] = {
                'wordlist': 'web-parameter-names',
                'candidate_exact': 'q',
                'max_candidates': 1,
            }
        with tempfile.TemporaryDirectory(prefix='anubis-parameter-training-') as temporary:
            request_path = Path(temporary) / 'requests.json'
            request_path.write_text(json.dumps(request))
            os.chmod(request_path, 0o600)
            command = [
                str(ROOT / 'bin' / 'anubis'), '--home', str(app_home), 'scan',
                '--no-update', '--builtin-only', '--allow-private', '--skip-katana',
                '--target', base, '--seed', base + path, '--request-file', str(request_path),
                '--threads', '1', '--rate', '2', '--max-pages', '1', '--depth', '0',
                '--max-requests', '60', '--duration', '60s',
            ]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=70)
            print(result.stdout, end='')
            if result.stderr:
                print(result.stderr, end='', file=__import__('sys').stderr)
            if result.returncode:
                raise SystemExit(f'{name} parameter-discovery scan failed (exit {result.returncode})')
        artifacts = sorted((app_home / 'artifacts').glob('*/result.json'), key=lambda item: item.stat().st_mtime, reverse=True)
        assert artifacts, f'{name}: scanner wrote no result'
        data = json.loads(artifacts[0].read_text())
        runs = [entry for entry in data.get('wordlist_runs', []) if entry.get('mode') == 'parameter-discovery']
        assert len(runs) == 1, f'{name}: parameter-discovery record missing'
        run = runs[0]
        assert run['sha256'] == EXPECTED_HASH, f'{name}: pinned SecLists provenance missing'
        assert run['tried'] + run['untried'] == run['selected'], f'{name}: candidate accounting mismatch'
        observations = [ep['url'] for ep in data['endpoints'] if ep.get('source') == 'wordlist:web-parameter-names']
        if name == 'juice-shop':
            assert len(observations) == 1 and 'q=%5BANUBIS_VALUE%5D' in observations[0], 'Juice Shop q positive control was not discovered'
            verified_sql = [f for f in data.get('findings', []) if f.get('status') == 'verified' and 'SQL injection' in f.get('title', '') and f.get('parameter') == 'q']
            assert verified_sql, 'Juice Shop q positive control did not reach the deterministic SQL verifier'
        row = {
            'service': name,
            'scan_id': data['id'],
            'status': data['status'],
            'requests': data['requests'],
            'requests_by_stage': data.get('requests_by_stage', {}),
            'parameter_discovery': run,
            'parameter_observations': observations,
            'finding_counts': {
                'verified': sum(f.get('status') == 'verified' for f in data.get('findings', [])),
                'potential': sum(f.get('status') == 'potential' for f in data.get('findings', [])),
            },
        }
        summary.append(row)
        print(json.dumps({'parameter_discovery_training': row}, sort_keys=True))
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)
    print(f'Parameter discovery summary: {summary_path}')


if __name__ == '__main__':
    main()
