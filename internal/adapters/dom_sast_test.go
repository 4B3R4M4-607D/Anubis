package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anubis/internal/toolchain"
)

func TestSelectDOMSASTInputsReportsOversizedAssets(t *testing.T) {
	selected, skipped := selectDOMSASTInputs(map[string][]byte{
		"https://app.example/within.js": make([]byte, domSASTMaxTargetBytes),
		"https://app.example/large.js":  make([]byte, domSASTMaxTargetBytes+1),
	})
	if len(selected) != 1 || len(selected["https://app.example/within.js"]) != domSASTMaxTargetBytes {
		t.Fatalf("unexpected selected assets: %v", selected)
	}
	if len(skipped) != 1 || skipped[0] != "https://app.example/large.js" {
		t.Fatalf("unexpected skipped assets: %v", skipped)
	}
}

func TestDOMSASTProducesPotentialForSinkAndRedactsToolOutput(t *testing.T) {
	const source = "const privateInput = location.hash; document.body.innerHTML = privateInput;"
	const leak = "private parser diagnostic must not persist"
	manager, scratch := fakeDOMSASTManager(t, fmt.Sprintf(`[{
  "filePath":"%%s",
  "errorCount":0,
  "warningCount":1,
  "fatalErrorCount":0,
  "messages":[{"ruleId":"no-unsanitized/property","severity":1,"line":1,"column":54,"message":"%s"}]
}]`, leak))
	findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/app.js": []byte(source)}, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %#v", findings)
	}
	finding := findings[0]
	if finding.Status != "potential" || finding.Severity != "medium" || !strings.Contains(finding.Title, "no-unsanitized/property") {
		t.Fatalf("unsafe finding classification: %#v", finding)
	}
	if strings.Contains(finding.Evidence+finding.PoC, source) || strings.Contains(finding.Evidence, leak) {
		t.Fatal("source or raw tool message leaked into evidence")
	}
	assertDOMSASTArtifactsDoNotContain(t, scratch, source, leak)
}

func TestDOMSASTParserFailureIsCoverageGapWithoutRawMessage(t *testing.T) {
	const source = "class NewSyntax { static { this.value = 1; } }"
	const leak = "private parser error snippet"
	manager, scratch := fakeDOMSASTManager(t, fmt.Sprintf(`[{
  "filePath":"%%s",
  "errorCount":1,
  "warningCount":0,
  "fatalErrorCount":1,
  "messages":[{"ruleId":null,"severity":2,"fatal":true,"line":1,"column":1,"message":"%s"}]
}]`, leak))
	findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/app.js": []byte(source)}, scratch)
	if err == nil || !IsCoverageIncomplete(err) {
		t.Fatalf("parser failure should be classified as partial coverage: findings=%#v err=%v", findings, err)
	}
	if len(findings) != 0 || strings.Contains(err.Error(), leak) || strings.Contains(err.Error(), source) {
		t.Fatalf("parser diagnostic leaked content or yielded a sink finding: %#v %v", findings, err)
	}
	assertDOMSASTArtifactsDoNotContain(t, scratch, source, leak)
}

func TestDOMSASTRetriesLegacyWithScriptInNonStrictMode(t *testing.T) {
	program := `#!/bin/sh
for f in "$1"/*.js; do name=${f##*/}; break; done
if [ "${ANUBIS_DOM_SAST_SOURCE_TYPE:-module}" = script ]; then
  printf '[{"filePath":"%s","errorCount":0,"warningCount":0,"fatalErrorCount":0,"messages":[]} ]\n' "$name"
else
  printf '[{"filePath":"%s","errorCount":1,"warningCount":0,"fatalErrorCount":1,"messages":[{"severity":2,"message":"Parsing error: \\u0027with\\u0027 in strict mode"}]}]\n' "$name"
fi
`
	manager, scratch := fakeDOMSASTManager(t, "[]")
	versionDir := filepath.Join(manager.Dir, "dom-sast", "fixture")
	binary := filepath.Join(versionDir, "dom-sast")
	if err := os.WriteFile(binary, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(program))
	lock := toolchain.Lock{Name: "dom-sast", Version: "fixture", SHA256: hex.EncodeToString(digest[:])}
	manifest, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versionDir, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/legacy.js": []byte("function check(form) { with (form) { return value; } }")}, scratch)
	if err != nil || len(findings) != 0 {
		t.Fatalf("legacy script retry should parse without findings: findings=%#v err=%v", findings, err)
	}
	entries, err := os.ReadDir(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected module and script fallback execution audits, got %d", len(entries))
	}
}

// classicScriptProgram answers the module parse with the specific 'with' diagnostic
// and lets the caller choose the script-mode payload.
func classicScriptProgram(t *testing.T, scriptBranch string) string {
	t.Helper()
	return `#!/bin/sh
for f in "$1"/*.js; do name=${f##*/}; done
if [ "${ANUBIS_DOM_SAST_SOURCE_TYPE:-module}" = script ]; then
` + scriptBranch + `
else
  printf '[{"filePath":"%s","errorCount":1,"warningCount":0,"fatalErrorCount":1,"messages":[{"severity":2,"fatal":true,"line":2,"column":3,"message":"Parsing error: \\u0027with\\u0027 in strict mode"}]}]\n' "$name"
fi
`
}

func installDOMSASTProgram(t *testing.T, manager toolchain.Manager, program string) {
	t.Helper()
	versionDir := filepath.Join(manager.Dir, "dom-sast", "fixture")
	binary := filepath.Join(versionDir, "dom-sast")
	if err := os.WriteFile(binary, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(program))
	lock := toolchain.Lock{Name: "dom-sast", Version: "fixture", SHA256: hex.EncodeToString(digest[:])}
	manifest, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versionDir, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
}

// A classic script that uses `with` must still yield sink warnings after the
// module-mode parse failure, and the same code with textContent must stay clean.
func TestDOMSASTLegacyScriptFallbackKeepsSinkRules(t *testing.T) {
	const leak = "private fallback diagnostic must not persist"
	program := classicScriptProgram(t, `  printf '[{"filePath":"%s","errorCount":0,"warningCount":1,"fatalErrorCount":0,"messages":[{"ruleId":"no-unsanitized/property","severity":1,"line":3,"column":5,"message":"`+leak+`"}]}]\n' "$name"`)
	manager, scratch := fakeDOMSASTManager(t, "[]")
	installDOMSASTProgram(t, manager, program)
	const source = "function render(form) { with (form) { document.body.innerHTML = value; } }"
	findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/legacy-sink.js": []byte(source)}, scratch)
	if err != nil {
		t.Fatalf("legacy-script fallback findings should not be a coverage gap: %v", err)
	}
	if len(findings) != 1 || findings[0].Status != "potential" || !strings.Contains(findings[0].Title, "no-unsanitized/property") {
		t.Fatalf("fallback sink rule did not produce one potential finding: %#v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "line 3, column 5") {
		t.Fatalf("fallback finding lost the script-mode location: %#v", findings[0])
	}
	if strings.Contains(findings[0].Evidence+findings[0].PoC, source) || strings.Contains(findings[0].Evidence, leak) {
		t.Fatal("source or raw fallback message leaked into evidence")
	}
	assertDOMSASTArtifactsDoNotContain(t, scratch, source, leak)
}

// Module-only syntax mixed with `with` cannot be parsed by either config, so the
// stage must stay partial instead of reporting a clean file.
func TestDOMSASTLegacyScriptFallbackModuleSyntaxMixedStaysPartial(t *testing.T) {
	program := classicScriptProgram(t, `  printf '[{"filePath":"%s","errorCount":1,"warningCount":0,"fatalErrorCount":1,"messages":[{"severity":2,"fatal":true,"line":1,"column":1,"message":"Parsing error: \\u0027import\\u0027 and \\u0027export\\u0027 may appear only with \\u0027sourceType: module\\u0027"}]}]\n' "$name"`)
	manager, scratch := fakeDOMSASTManager(t, "[]")
	installDOMSASTProgram(t, manager, program)
	const source = "import { helper } from './helper.js'; function render(form) { with (form) { document.body.innerHTML = value; } }"
	findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/mixed.js": []byte(source)}, scratch)
	if err == nil || !IsCoverageIncomplete(err) {
		t.Fatalf("mixed module/script parse failure must stay partial: findings=%#v err=%v", findings, err)
	}
	if len(findings) != 0 {
		t.Fatalf("unparsed file must not yield sink findings: %#v", findings)
	}
	if strings.Contains(err.Error(), source) {
		t.Fatal("parser coverage reason leaked source text")
	}
	assertDOMSASTArtifactsDoNotContain(t, scratch, source)
}

// A failed or empty fallback response means the file was never analyzed.
func TestDOMSASTLegacyScriptFallbackFailureStaysPartial(t *testing.T) {
	for name, branch := range map[string]string{
		"empty-output":  `  printf '[]\n'`,
		"fatal-nonzero": "  exit 3",
		"garbage-json":  `  printf 'not json\n'`,
	} {
		t.Run(name, func(t *testing.T) {
			manager, scratch := fakeDOMSASTManager(t, "[]")
			installDOMSASTProgram(t, manager, classicScriptProgram(t, branch))
			findings, err := DOMSAST(t.Context(), manager, map[string][]byte{"https://lab.example/legacy.js": []byte("with (form) { document.body.innerHTML = value; }")}, scratch)
			if err == nil || !IsCoverageIncomplete(err) {
				t.Fatalf("fallback %s must stay partial: findings=%#v err=%v", name, findings, err)
			}
			if len(findings) != 0 {
				t.Fatalf("fallback %s produced findings without a parse result: %#v", name, findings)
			}
		})
	}
}

// Cancellation during the fallback run must surface as a coverage gap, not as a
// clean file or a hard failure.
func TestDOMSASTLegacyScriptFallbackCancellationStaysPartial(t *testing.T) {
	// The module run drops a marker; the script run then blocks long enough for
	// the test to cancel the context.
	program := classicScriptProgram(t, "  touch \"$(dirname \"$1\")/script-started\"\n  sleep 30")
	manager, scratch := fakeDOMSASTManager(t, "[]")
	installDOMSASTProgram(t, manager, program)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			matches, _ := filepath.Glob(filepath.Join(scratch, ".dom-sast-*", "script-started"))
			if len(matches) > 0 {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	started := time.Now()
	findings, err := DOMSAST(ctx, manager, map[string][]byte{"https://lab.example/legacy.js": []byte("with (form) { document.body.innerHTML = value; }")}, scratch)
	if time.Since(started) > 20*time.Second {
		t.Fatal("cancellation did not stop the fallback run")
	}
	if err == nil || !IsCoverageIncomplete(err) {
		t.Fatalf("cancelled fallback must stay partial: findings=%#v err=%v", findings, err)
	}
	if len(findings) != 0 {
		t.Fatalf("cancelled fallback produced findings: %#v", findings)
	}
}

func fakeDOMSASTManager(t *testing.T, jsonFormat string) (toolchain.Manager, string) {
	t.Helper()
	root := t.TempDir()
	scratch := filepath.Join(root, "scratch")
	if err := os.Mkdir(scratch, 0700); err != nil {
		t.Fatal(err)
	}
	versionDir := filepath.Join(root, "tools", "dom-sast", "fixture")
	if err := os.MkdirAll(versionDir, 0700); err != nil {
		t.Fatal(err)
	}
	program := "#!/bin/sh\nfor f in \"$1\"/*.js; do break; done\nprintf '" + strings.ReplaceAll(jsonFormat, "'", "'\\''") + "\\n' \"$f\"\n"
	binary := filepath.Join(versionDir, "dom-sast")
	if err := os.WriteFile(binary, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(program))
	lock := toolchain.Lock{Name: "dom-sast", Version: "fixture", SHA256: hex.EncodeToString(digest[:])}
	manifest, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(versionDir, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("fixture", filepath.Join(root, "tools", "dom-sast", "current")); err != nil {
		t.Fatal(err)
	}
	return toolchain.Manager{Dir: filepath.Join(root, "tools")}, scratch
}

func assertDOMSASTArtifactsDoNotContain(t *testing.T, root string, secrets ...string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			if bytesContain(data, []byte(secret)) {
				t.Errorf("sensitive source/tool output persisted in %s", filepath.Base(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func bytesContain(data, fragment []byte) bool {
	return strings.Contains(string(data), string(fragment))
}
