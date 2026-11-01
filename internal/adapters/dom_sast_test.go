package adapters

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
