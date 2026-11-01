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
