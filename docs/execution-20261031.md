# Implementation checkpoint — 2026-10-31

Parent plan: `review-next-plan.md`. This is an incremental checkpoint, not
completion of the entire seven-milestone plan.

Implemented:

- Fixed the unlocked request-counter read on the budget-denied path.
- Refresh per-stage counters after external tool execution.
- `--cookies-file` / input-only `--cookie-jar`: Netscape import, HttpOnly prefix,
  host/domain/path/Secure/session/expiry handling, public-suffix rejection,
  explicit-origin guard, raw Cookie conflict, credential scrub and curl placeholder.
  Imported jar is a fixed session snapshot: no rotation or file writeback yet.
- Opt-in `--robots` / `--sitemap`: scoped metadata requests, robots path hints,
  sitemap indexes/XML namespaces, document/URL limits, directive rejection,
  deduplication and existing side-effect filtering. Robots group directives are
  treated as discovery hints, not crawler authorization. Gzip files remain pending.
- Regression coverage for cookie boundaries, invalid input/error redaction,
  delivery/evidence/PoC, metadata scope exclusion and blocked logout URLs.

Live baseline: seven HTTP services were assessed with builtin checks at two
threads, 10 requests/sec per run, eight pages, 60 requests, 20 seconds each.
Includes WebWolf companion; these are six applications plus WebWolf, not seven
independent detection corpora. All runs produced partial artifacts successfully.

| Service | Requests | Endpoints | All finding records (includes observations) |
| --- | ---: | ---: | ---: |
| Juice Shop | 18 | 8 | 3 |
| DVWA | 1 | 1 | 2 |
| VulnerableApp | 10 | 5 | 5 |
| WebGoat | 5 | 1 | 2 |
| WebWolf | 5 | 1 | 1 |
| bWAPP | 1 | 1 | 3 |
| VulnNodeApp | 18 | 5 | 6 |

Evidence (ignored):
`anubis-data/training/20261031T232007-seven-services/summary.json`.
Corpus benchmark: 48/48 passed, detector TP/FP/FN/TN=12/0/0/22,
reflection=5/0/0/4, access=2/0/0/3. These metrics remain corpus-specific.
The baseline did not supply authenticated sessions; it does not establish
authenticated endpoint or external-verifier coverage. Source-map verdicts are
still from the existing detector and retain the review's classification caveat.

Validation: build, `go vet ./...`, `go test -race ./...`, and `git diff --check`
passed. The metadata network-boundary test initially compared URL.Host to a
hostname without its explicit port; it was corrected to compare Hostname(),
while still rejecting every outside hostname.

Remaining work, in order:

1. Discovery/crawl budget starvation, strengthened disclosure parsers/controls
   and evidence-versus-impact classification from M1.
2. Shared RequestSpec + method/body forwarding, session rotation and complete
   form controls. POST experiments must carry the selected workflow policy.
3. Candidate-driven Dalfox/sqlmap evidence, optional browser and toolchain runtime
   compatibility. These have not been implemented by this checkpoint.
4. OAST provider/correlation/polling and local callback fixtures; installer
   dependency profiles and fresh-host zero-sudo validation.
5. Authenticated lab regressions and positive/patched controls for each change.

Consult this file together with `progress.md` and `review-next-plan.md`; do not
advertise the remaining flags or capabilities as already available.
