#!/usr/bin/env python3
"""Compare discovery on a labelled loopback fixture without using managed scanners."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlsplit

EXPECTED = {
    "/": "entry",
    "/linked": "html",
    "/nested": "html",
    "/redirect": "html",
    "/redirect-final": "redirect",
    "/sitemap-only": "sitemap",
    "/rendered": "chromium",
}
EXCLUDED = "/excluded"


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.visits.append(path)
        base = "http://%s:%s" % self.server.server_address
        bodies = {
            "/": """<a href="/linked">Linked</a><a href="/redirect">Redirect</a>
                <a href="/excluded">Excluded</a><script>
                setTimeout(() => {
                  const anchor = document.createElement("a");
                  anchor.href = String.fromCharCode(47,114,101,110,100,101,114,101,100);
                  document.body.append(anchor);
                }, 75);
                </script>""",
            "/linked": '<a href="/nested">Nested</a>',
            "/nested": "<h1>Nested</h1>",
            "/redirect-final": "<h1>Redirect destination</h1>",
            "/sitemap-only": "<h1>Sitemap only</h1>",
            "/rendered": "<h1>Rendered link</h1>",
            EXCLUDED: "<h1>Excluded</h1>",
            "/robots.txt": f"User-agent: *\nSitemap: {base}/sitemap.xml\n",
            "/sitemap.xml": f"<urlset><url><loc>{base}/sitemap-only</loc></url></urlset>",
        }
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/redirect-final")
            self.end_headers()
            return
        self.send_response(200 if path in bodies else 404)
        content_type = {
            "/robots.txt": "text/plain",
            "/sitemap.xml": "application/xml",
        }.get(path, "text/html")
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(bodies.get(path, "").encode())

    def log_message(self, *_):
        pass


@contextmanager
def fixture():
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        server.visits = []
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield "http://%s:%s" % server.server_address, server.visits
        finally:
            server.shutdown()
            thread.join()


def run(args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=50)
    if result.returncode != 0:
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr or result.stdout}")
    return result.stdout


def legacy_katana(binary, base):
    # Reproduce the old adapter's crawler mode and disable redirects.
    output = run([
        str(binary), "-u", base + "/", "-d", "4", "-c", "1", "-rl", "10",
        "-ns", "-cs", "^" + re.escape(base) + "/", "-cos", "^" + re.escape(base + EXCLUDED) + "$",
        "-duc", "-jsonl", "-silent", "-nc", "-dr", "-omit-raw", "-omit-body",
    ])
    return [json.loads(line)["request"]["endpoint"] for line in output.splitlines() if line.strip()]


def native(binary, base, *flags):
    with tempfile.TemporaryDirectory() as home:
        run([
            str(binary), "--home", home, "scan", "--builtin-only", "--no-update",
            "--allow-private", "--duration", "35s", "--max-requests", "80", "--max-pages", "12",
            "--threads", "1", "--rate", "10", "--depth", "4",
            "--target", base + "/", "--exclude", base + EXCLUDED, *flags,
        ])
        reports = list(Path(home).glob("artifacts/*/result.json"))
        if len(reports) != 1:
            raise RuntimeError("expected one Anubis result for the fixture")
        result = json.loads(reports[0].read_text())
        return [entry["url"] for entry in result["endpoints"]]


def measure(walk):
    with fixture() as (base, visits):
        emitted = {urlsplit(endpoint).path or "/" for endpoint in walk(base)}
        visited = set(visits)
    covered = emitted & visited & EXPECTED.keys()
    return {
        "covered": sorted(covered),
        "missed": sorted(EXPECTED.keys() - covered),
        "excluded_requests": visits.count(EXCLUDED),
        "emitted_without_fixture_visit": sorted((emitted & EXPECTED.keys()) - visited),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anubis", type=Path, default=Path("bin/anubis"))
    parser.add_argument("--katana", type=Path, default=Path.home() / ".local/share/anubis/tools/katana/current/katana")
    args = parser.parse_args()

    report = {
        "schema_version": 1,
        "expected_routes": EXPECTED,
        "excluded_route": EXCLUDED,
        "runs": {
            "katana_legacy": measure(lambda base: legacy_katana(args.katana, base)),
            "anubis_static": measure(lambda base: native(args.anubis, base)),
            "anubis_with_metadata": measure(lambda base: native(args.anubis, base, "--robots", "--sitemap")),
            "anubis_with_metadata_and_chromium": measure(
                lambda base: native(args.anubis, base, "--robots", "--sitemap", "--browser-crawl")
            ),
        },
    }
    print(json.dumps(report, indent=2))
    runs = report["runs"]
    expected_native = {
        "anubis_static": {route for route, source in EXPECTED.items() if source in {"entry", "html", "redirect"}},
        "anubis_with_metadata": EXPECTED.keys() - {"/rendered"},
        "anubis_with_metadata_and_chromium": EXPECTED.keys(),
    }
    if any(run["excluded_requests"] for run in runs.values()):
        raise SystemExit("an engine requested the excluded fixture route")
    for key, want in expected_native.items():
        if set(runs[key]["covered"]) != want:
            raise SystemExit(f"unexpected fixture coverage for {key}")


if __name__ == "__main__":
    main()
