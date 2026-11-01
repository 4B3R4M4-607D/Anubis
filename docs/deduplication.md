Contoh nya crawler menemukan 2 endpoint
http://xxx.com/a?b=c
http://xxx.com/a?b=c&d=e
Dengan menggunakan prinsip deduplication biasa, maka 2 url ini uniq dan tidak memiliki kesamaan. Namun, untuk meng-efesiensi waktu dan resource, anubis harus ambil salah satu dan yang paling panjang yaitu:
http://xxx.com/a?b=c&d=e
Alasannya, karena dengan melakukan scan kepada:
http://xxx.com/a?b=c&d=e
itu sama dengan melakukan scan pada
http://xxx.com/a?b=c

Selanjutnya, contoh crawler mendapatkan 2 endpoint
http://xxx.com/a?=1&b=2
http://xxx.com/a?=2&b=1
Dengan menggunakan prinsip deduplication biasa, 2 url ini tidak memiliki kesamaan. Ke 2 enpoint ini uniq. Sama seperti di atas, guna meng-efesiensi sumber daya dan waktu, ambil salah satu nya saja, karena ini adalah 2 parameter yang sama dan hanya memiliki nilai yang berbeda, deduplicator biasa akan menganggap ini sebagai 2 endpoint yang berbeda.
contoh:
anubis mengambil http://xxx.com/a?=1&b=2 dan membuang http://xxx.com/a?=2&b=1

## Review Anubis deduplication risks (2026-11-02)

The two examples describe useful *surface grouping*, but they are not generally
safe URL equivalences and should not be used to delete requests from the scan
queue.

### Why “keep the longest query” can be wrong

`/a?b=c` and `/a?b=c&d=e` share a path and one key, but the server may return
something different when `d` is present. The shorter request may exercise a
missing-parameter validation path, a default value, a different authorization
branch, or a vulnerable fallback. More bytes in the URL do not mean more coverage.

Likewise, query order, repeated keys, empty keys, and values may be meaningful to
framework parsers, caches, signatures, WAFs, and application code. In the proposed
`?=1&b=2` / `?=2&b=1` pair, the empty-name parameter's value changes from `1` to
`2`, and `b` changes from `2` to `1`; those are different input assignments. A
simple sorted-name key would hide that distinction. Duplicate keys such as
`?role=user&role=admin` are especially unsafe to collapse because applications
may select the first value, last value, or all values.

### Safe policy

- Deduplicate exact fetches by normalized method + origin + path + raw query (after
  removing only the fragment). This prevents literal re-fetch loops while
  preserving distinct input values and parameter ordering.
- Maintain a second *analysis surface* key for endpoint grouping: method + origin
  + path + sorted multiset of decoded parameter names, preserving duplicate
  counts and empty names. This groups values only for summaries and parameter-name
  inventory; it must not suppress request variants from verification.
- Never claim that a longer query subsumes a shorter one. At most, label a
  parameter-name superset as a candidate for representative crawling. Preserve
  both original URLs and record any skipped variant explicitly before a future
  optimization is enabled.
- Keep crawler URL identity monotonic within a scan. A URL moves once from unseen
  to queued to visited; normalization must never rewrite a visited URL back into
  a new queue identity. Bound queue size, pages, request count, depth, retries and
  duration. Do not recursively run the entire wordlist under every discovered
  path; Anubis's initial hidden-path profile is root-scoped and capped at 25
  candidates per scan.
- Deduplicate findings with stable vulnerability identity (rule/template + target
  + affected parameter/context), not merely host or path. Preserve distinct
  parameters and method/body contexts. Grouping findings for display must not
  mutate scan scheduling or verdicts.

### Current implementation check

The built-in crawler currently uses exact URL strings (after fragment removal and
adding `/` for empty paths) in its `seen` map. It does not implement “longest query
wins,” so the two examples are not merged by that rule. External Nuclei findings
are keyed by template ID plus matched URL; WPScan findings are keyed by component,
advisory and target. Anubis's endpoint report may still show semantically similar
URLs as separate rows; that is preferable to silently losing a test case.

Potential self-DoS/infinite-loop hazards are recursive path fuzzing, normalizing
between two URL spellings on every crawl round, and a retry/dedup key that changes
when query order changes. The controls above make dedup independent of responses,
keep one stable identity per queued URL, and ensure every loop has finite work
limits. Before adding query-shape deduplication, add property tests for reordered
keys, duplicate keys, empty names, changed values, encoded names, and a crawler
fixture that revisits equivalent URLs until its page/request cap.
