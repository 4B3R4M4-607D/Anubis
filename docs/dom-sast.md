# DOM SAST parser modes

## Purpose

Anubis downloads JavaScript assets found during the scoped crawl and runs a
managed, pinned ESLint installation with Mozilla's `eslint-plugin-no-unsanitized`.
The rules look for unsafe DOM-writing patterns such as `innerHTML`. A match is a
`potential` sink lead only; this stage does not prove that attacker-controlled
data reaches the sink or that a browser executes the code.

## Why there are two parser modes

The primary configuration in
[`internal/toolchain/assets/dom-sast/eslint.config.mjs`](../internal/toolchain/assets/dom-sast/eslint.config.mjs)
parses assets as ES modules. This supports modern `import` / `export` syntax and
the files collected from contemporary applications. However, JavaScript loaded
with a classic `<script>` tag is not necessarily strict mode. DVWA's
`dvwa/js/dvwaPage.js` uses `with`, which is valid in a classic script but invalid
in an ES module. Treating that one parser error as a scan failure left the whole
DOM SAST stage partial even though this asset can be analyzed correctly under
classic-script grammar.

## Current fallback behavior

1. Analyze all selected assets with the pinned module-mode config.
2. Inspect structured ESLint JSON diagnostics in memory. If and only if a file's
   diagnostic contains the specific parser error `'with' in strict mode`, rerun
   just those files with the pinned classic-script config
   [`eslint.script.config.mjs`](../internal/toolchain/assets/dom-sast/eslint.script.config.mjs).
3. Replace the first-pass result for each retried file with the fallback result.
   If the fallback omits a retried file, truncates output, fails to parse JSON or
   exits unsuccessfully, the stage remains partial. Other module parser errors
   remain coverage gaps; Anubis does not guess a parser mode or silently suppress
   diagnostics.
4. Both invocations keep `--no-inline-config`, use the same pinned sink rules,
   bounded output and timeout, and produce separate sanitized execution audits.
   Raw source and ESLint messages are not written to those audit files.

The launcher selects config through the internal
`ANUBIS_DOM_SAST_SOURCE_TYPE=script` environment value. The normal runner supplies
only this value on fallback; the ordinary scan uses module mode. Package lock,
module config and script config have integrity checks. A config change must update
the expected digests, managed version identity, toolchain integrity test, and
stage fingerprint so old results cannot be mistaken for equivalent analysis.

## Reproduce and validate

Run adapter and toolchain tests, then the normal full checks:

```sh
go test ./internal/adapters ./internal/toolchain
make check
make build
python3 scripts/train-dom-sast-seven.py
```

The seven-app training script uses only loopback Docker services, one thread,
2 requests/second and an 80-request cap per app. It logs into the fixture-backed
apps using the lab credentials, stores its private summary under ignored
`anubis-data/training/`, and checks that all DOM SAST findings remain `potential`.
It is a coverage/runtime regression, not a SAST accuracy benchmark.

The 2026-11-02 run is recorded in
[`lab-coverage-matrix.md`](lab-coverage-matrix.md), summary
`anubis-data/training/20261102T001026-dom-sast-seven/summary.json`. All seven DOM
SAST stages completed, including DVWA (`dvwaPage.js`), with the existing sink
lead counts unchanged. Overall app scan status remained partial for unrelated
coverage limits. No external target was used.

## Remaining limits and contribution tasks

- `sourceType: script` is a grammar fallback, not a claim that all assets were
  loaded as classic scripts. Current selection is intentionally triggered only by
  the one well-understood strict-mode `with` diagnostic.
- Mixed module-only syntax plus `with`, parser errors from unsupported proposals,
  TypeScript/JSX transpilation, and large/minified parser compatibility remain
  uncovered. Preserve a partial stage whenever parsing is incomplete.
- The no-unsanitized rules identify sink patterns but do not establish
  source-to-sink flow, sanitizer correctness, reachability, or runtime behavior.
- Add an explicit safe fixture before broadening parser fallback heuristics. Test
  a module positive, classic-script `with` positive and negative, a fallback
  failure, output truncation, and preservation of partial status for unrelated
  parse errors. Keep findings `potential`.
- Any config/package change must preserve pinned provenance and user-local install
  behavior; no sudo or automatic network scan is needed for parser regression tests.

## Classic-script fixture coverage (2026-11-02)

`scripts/train-dom-sast.py` now also serves a classic-script pair inside an `with`
block (`legacy-sink.js` assigns `innerHTML`, `legacy-safe.js` assigns
`textContent`). All four assets are analysed in one run; the module parser rejects
the two `with` files with the strict-mode diagnostic, the classic config re-runs
only those files, and the unsafe one still produces one `no-unsanitized/property`
warning at its script-mode position. Scan `9a067f3b320530f7fd47e73a` completed with
`input_count=4`, one lead on each unsafe file (`positive.js`, `legacy-sink.js`) and
none on the two controls. No source text or raw parser message appears in the
artifacts.

Adapter tests added for: rule firing after the fallback (with script-mode
line/column preserved), mixed module-only syntax plus `with` staying `partial`,
empty/failed/garbage fallback output staying `partial`, and cancellation during the
fallback stopping the run and reporting a coverage gap rather than a clean file.

## Minified bundle evaluation (2026-11-02)

Semgrep 1.183.0 cannot parse Juice Shop's 1,242,633-byte rolldown bundle: it returns
`Syntax error` (code 3) with no span and zero results, and `--timeout 180` does not
change it. The pinned ESLint stage parses the same asset and reports seven sink
leads (scan `1c4b98c9f4ee486493695a53`), so large-bundle sink coverage exists as an
independent signal while Semgrep stays `partial`.

A synthetic minified fixture using top-level `await`, a private class field and a
`static {}` block parses cleanly in ESLint (one correct warning) and produces a
positioned `PartialParsing` error in Semgrep while still returning one taint result.
A 1.17 MB single-line file produces a Semgrep rule timeout instead of a syntax
error, so both failure modes are size/latency as well as grammar related. No
`sourceType` guessing is introduced, and sink leads are never promoted to XSS.
