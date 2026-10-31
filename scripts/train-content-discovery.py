#!/usr/bin/env python3
"""Run a bounded SecLists web-content discovery lesson against all seven local apps.

Uses anonymous GETs only; all Docker targets are loopback-published lab services.
Each app gets a private Anubis data home and at most three candidates per run.
"""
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


def main():
    source = ROOT / 'anubis-data' / 'wordlists'
    for name in ('web-content-common.txt', 'SecLists-LICENSE.txt'):
        assert (source / name).is_file(), f'missing installed pinned SecLists file: {name}'
    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-content-discovery')
    run_dir.mkdir(parents=True, mode=0o700)
    summary = []
    for name, port, path in APPS:
        base = f'http://127.0.0.1:{port}'
        app_home = run_dir / name
        (app_home / 'wordlists').mkdir(parents=True, mode=0o700)
        for filename in ('web-content-common.txt', 'SecLists-LICENSE.txt'):
            shutil.copyfile(source / filename, app_home / 'wordlists' / filename)
            os.chmod(app_home / 'wordlists' / filename, 0o600)
        request = [{
            'url': base + path,
            'method': 'GET',
            'content_discovery': {
                'wordlist': 'web-content-common',
                'candidate_contains': 'Admin',
                'max_candidates': 3,
            },
        }]
        with tempfile.TemporaryDirectory(prefix='anubis-content-training-') as temporary:
            request_path = Path(temporary) / 'requests.json'
            request_path.write_text(json.dumps(request))
            os.chmod(request_path, 0o600)
            command = [
                str(ROOT / 'bin' / 'anubis'), '--home', str(app_home), 'scan',
                '--no-update', '--builtin-only', '--allow-private', '--skip-katana',
                '--target', base, '--seed', base + path, '--request-file', str(request_path),
                '--threads', '1', '--rate', '2', '--max-pages', '1', '--depth', '0',
                '--max-requests', '30', '--duration', '60s',
            ]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=70)
            print(result.stdout, end='')
            if result.stderr:
                print(result.stderr, end='', file=__import__('sys').stderr)
            if result.returncode:
                raise SystemExit(f'{name} content-discovery scan failed (exit {result.returncode})')
        artifacts = sorted((app_home / 'artifacts').glob('*/result.json'), key=lambda item: item.stat().st_mtime, reverse=True)
        assert artifacts, f'{name}: scanner wrote no result'
        data = json.loads(artifacts[0].read_text())
        runs = [entry for entry in data.get('wordlist_runs', []) if entry.get('mode') == 'content-discovery']
        assert len(runs) == 1, f'{name}: content-discovery record missing'
        assert runs[0]['sha256'] == '47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a'
        assert runs[0]['tried'] + runs[0]['untried'] == runs[0]['selected']
        found = [ep['url'] for ep in data['endpoints'] if ep.get('source') == 'wordlist:web-content-common']
        row = {
            'service': name,
            'scan_id': data['id'],
            'status': data['status'],
            'requests': data['requests'],
            'requests_by_stage': data.get('requests_by_stage', {}),
            'content_discovery': runs[0],
            'discovered_paths': found,
        }
        summary.append(row)
        print(json.dumps({'content_discovery_training': row}, sort_keys=True))
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)
    print(f'Content discovery summary: {summary_path}')


if __name__ == '__main__':
    main()
