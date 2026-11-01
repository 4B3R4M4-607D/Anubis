package stagecache

import (
	"strings"
	"testing"

	"anubis/internal/model"
	"anubis/internal/scope"
)

func fixtureInput() FingerprintInput {
	return FingerprintInput{
		Stage: "semgrep", Adapter: "semgrep-js-v1", Tool: "semgrep",
		ToolVersion: "1.2.3", ToolSHA256: strings.Repeat("a", 64),
		RulesSHA256: strings.Repeat("b", 64),
		Include:     []scope.Rule{{Host: "example.test"}}, Methods: []string{"GET"},
		Options: []string{"--config=p/rule.yml"},
		Inputs:  []Input{{URL: "https://EXAMPLE.test/app.js", Body: []byte("const a=1")}},
	}
}

func TestFingerprintCanonicalAndContentSensitive(t *testing.T) {
	base := fixtureInput()
	base.Include = append(base.Include, scope.Rule{Host: "z.example.test"})
	want, count, err := Fingerprint(base)
	if err != nil || count != 1 {
		t.Fatalf("Fingerprint() = %q, %d, %v", want, count, err)
	}

	reordered := fixtureInput()
	reordered.Methods = []string{"GET", "GET"}
	reordered.Options = []string{"--config=p/rule.yml", "--config=p/rule.yml"}
	reordered.Include = []scope.Rule{{Host: "z.example.test"}, {Host: "example.test"}}
	reordered.Inputs = append(reordered.Inputs, Input{URL: "https://example.test/app.js", Body: []byte("const a=1")})
	got, _, err := Fingerprint(reordered)
	if err != nil || got != want {
		t.Fatalf("set ordering and duplicate inputs should canonicalize: %q want %q err=%v", got, want, err)
	}
	changedScope := fixtureInput()
	changedScope.Include = append(changedScope.Include, scope.Rule{Host: "other.example.test"})
	got, _, err = Fingerprint(changedScope)
	if err != nil || got == want {
		t.Fatalf("changed scope must change fingerprint: %q %v", got, err)
	}

	changed := fixtureInput()
	changed.Inputs[0].Body = []byte("const a=2")
	got, _, err = Fingerprint(changed)
	if err != nil || got == want {
		t.Fatalf("changed content must change fingerprint: %q %v", got, err)
	}
}

func TestFingerprintRejectsUnsafeInputs(t *testing.T) {
	for _, mutate := range []func(*FingerprintInput){
		func(in *FingerprintInput) { in.HasAuth = true },
		func(in *FingerprintInput) { in.HasStatefulIO = true },
		func(in *FingerprintInput) { in.Inputs[0].URL += "?token=secret" },
		func(in *FingerprintInput) { in.Inputs[0].URL = "file:///tmp/a.js" },
	} {
		in := fixtureInput()
		mutate(&in)
		if _, _, err := Fingerprint(in); err == nil {
			t.Fatalf("unsafe input accepted: %+v", in)
		}
	}
}

func TestFingerprintTracksPolicyAndToolProvenance(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*FingerprintInput)
	}{
		{"adapter", func(in *FingerprintInput) { in.Adapter = "semgrep-js-v2" }},
		{"version", func(in *FingerprintInput) { in.ToolVersion = "1.2.4" }},
		{"binary", func(in *FingerprintInput) { in.ToolSHA256 = strings.Repeat("c", 64) }},
		{"rules", func(in *FingerprintInput) { in.RulesSHA256 = strings.Repeat("d", 64) }},
		{"exclude", func(in *FingerprintInput) { in.Exclude = []scope.Rule{{Host: "blocked.example.test"}} }},
		{"private-policy", func(in *FingerprintInput) { in.AllowPrivate = true }},
		{"method", func(in *FingerprintInput) { in.Methods = []string{"GET", "HEAD"} }},
		{"option", func(in *FingerprintInput) { in.Options = []string{"--max-target-bytes=999999"} }},
	}
	base, _, err := Fingerprint(fixtureInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fixtureInput()
			tc.mutate(&in)
			got, _, err := Fingerprint(in)
			if err != nil || got == base {
				t.Fatalf("changed %s did not change fingerprint: %q %v", tc.name, got, err)
			}
		})
	}
}

func TestFingerprintTracksMultipleEmbeddedInputsFromOneSourceMap(t *testing.T) {
	in := fixtureInput()
	in.Inputs = []Input{
		{URL: "https://example.test/app.js.map", Identity: "anubis-source-0-aaaaaaaa", Body: []byte("source one")},
		{URL: "https://example.test/app.js.map", Identity: "anubis-source-1-bbbbbbbb", Body: []byte("source two")},
	}
	base, count, err := Fingerprint(in)
	if err != nil || count != 2 {
		t.Fatalf("multiple embedded inputs rejected/collapsed: count=%d err=%v", count, err)
	}
	changed := in
	changed.Inputs = append([]Input(nil), in.Inputs...)
	changed.Inputs[0].Identity = "anubis-source-2-cccccccc"
	got, _, err := Fingerprint(changed)
	if err != nil || got == base {
		t.Fatalf("source identity did not affect fingerprint: got=%q base=%q err=%v", got, base, err)
	}
}

func TestValidateReuseChecksOutputDigest(t *testing.T) {
	findings := []model.Finding{{ID: "f1", Tool: "semgrep/rule", URL: "https://example.test/app.js"}}
	digest, err := OutputDigest(findings)
	if err != nil {
		t.Fatal(err)
	}
	record := model.ToolStageArtifact{SchemaVersion: SchemaVersion, Status: "completed", Reusable: true, Fingerprint: "fp", OutputSHA256: digest}
	if err := ValidateReuse(record, "fp", findings); err != nil {
		t.Fatalf("valid artifact rejected: %v", err)
	}
	findings[0].Evidence = "tampered"
	if err := ValidateReuse(record, "fp", findings); err == nil {
		t.Fatal("tampered output accepted")
	}

	findings[0].Evidence = ""
	for _, mutate := range []func(*model.ToolStageArtifact){
		func(r *model.ToolStageArtifact) { r.SchemaVersion++ },
		func(r *model.ToolStageArtifact) { r.Status = "failed" },
		func(r *model.ToolStageArtifact) { r.Status = "partial" },
		func(r *model.ToolStageArtifact) { r.Reusable = false },
		func(r *model.ToolStageArtifact) { r.Fingerprint = "other" },
		func(r *model.ToolStageArtifact) { r.OutputSHA256 = strings.Repeat("0", 64) },
	} {
		bad := record
		mutate(&bad)
		if err := ValidateReuse(bad, "fp", findings); err == nil {
			t.Fatalf("invalid artifact accepted: %+v", bad)
		}
	}
}
