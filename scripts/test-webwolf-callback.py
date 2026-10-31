#!/usr/bin/env python3
"""Verify the local WebWolf landing receiver and inbox with one benign callback.

This validates the lab receiver only; it does not run Anubis OAST or contact any
public callback provider. A fresh token is sent once and then checked in the inbox.
"""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = 'http://127.0.0.1:38105'
USERNAME = os.environ.get('WEBGOAT_LAB_USERNAME', 'admin-webgoat')
PASSWORD = os.environ.get('WEBGOAT_LAB_PASSWORD', 'password')


def main():
    nonce = 'anubis-' + secrets.token_hex(12)
    absent_control = 'anubis-absent-' + secrets.token_hex(12)
    started = time.monotonic()
    callback_url = BASE + '/WebWolf/landing/' + nonce
    callback_request = urllib.request.Request(
        callback_url,
        headers={'User-Agent': 'Anubis-Local-Callback-Control/1.0'},
    )
    # The landing endpoint is intentionally unauthenticated so an SSRF target can
    # reach it. Do not forward the authenticated inbox session to the callback.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(callback_request, timeout=15) as response:
        callback_status = response.status
        response.read(100_000)

    jar = http.cookiejar.MozillaCookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    login = urllib.request.Request(
        BASE + '/WebWolf/login',
        data=urllib.parse.urlencode({'username': USERNAME, 'password': PASSWORD}).encode(),
    )
    with opener.open(login, timeout=15) as response:
        assert '/login' not in response.url, 'WebWolf fixture login failed'
    secrets_in_session = [cookie.value for cookie in jar if len(cookie.value) >= 6]
    with opener.open(BASE + '/WebWolf/requests', timeout=20) as response:
        inbox_status = response.status
        inbox = response.read(5 * 1024 * 1024).decode('utf8', 'replace')

    assert callback_status == 200, f'WebWolf callback returned HTTP {callback_status}'
    assert inbox_status == 200, f'WebWolf inbox returned HTTP {inbox_status}'
    assert nonce in inbox, 'unique callback did not appear in the authenticated WebWolf inbox'
    assert absent_control not in inbox, 'unsubmitted correlation control appeared in the inbox'

    run_dir = ROOT / 'anubis-data' / 'training' / time.strftime('%Y%m%dT%H%M%S-webwolf-callback')
    run_dir.mkdir(parents=True, mode=0o700)
    summary = {
        'service': 'webwolf',
        'callback_source': 'local host harness; no target-to-callback path in this test',
        'callback_route': '/WebWolf/landing/{unique-token}',
        'callback_status': callback_status,
        'inbox_status': inbox_status,
        'unique_callback_captured': True,
        'unsubmitted_control_absent': True,
        'token_sha256_prefix': hashlib.sha256(nonce.encode()).hexdigest()[:16],
        'duration_seconds': round(time.monotonic() - started, 3),
        'scope': 'loopback-only local lab; WebWolf receiver control, not Anubis OAST integration',
    }
    summary_path = run_dir / 'summary.json'
    summary_path.write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(summary_path, 0o600)
    rendered = json.dumps(summary)
    assert not any(secret in rendered for secret in secrets_in_session), 'session cookie leaked into summary'
    print(json.dumps(summary, sort_keys=True))
    print(f'WebWolf callback summary: {summary_path}')


if __name__ == '__main__':
    main()
