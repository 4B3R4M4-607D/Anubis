package adapters

import (
	"testing"

	"anubis/internal/scope"
)

func TestNucleiParseIsNotVerification(t *testing.T) {
	p, _ := scope.New([]string{"https://lab.example"}, nil)
	findings, e := parseNuclei(`{"template-id":"git-head","matched-at":"https://lab.example/.git/HEAD","info":{"name":"Git","severity":"medium"}}`, "test", p)
	if e != nil || len(findings) != 1 || findings[0].Status != "potential" {
		t.Fatal(findings, e)
	}
	if _, e = parseNuclei(`{"matched-at":"https://lab.example/"}`, "test", p); e == nil {
		t.Fatal("missing field accepted")
	}
	findings, e = parseNuclei(`{"template-id":"x","matched-at":"https://outside.example/","info":{}}`, "test", p)
	if e != nil || len(findings) != 0 {
		t.Fatal(findings, e)
	}
}

func TestDalfoxCandidateAndMalformedOutput(t *testing.T) {
	findings, e := parseDalfox(`{"type":"V","param":"q","poc":"controlled fixture"}`, "test", "https://lab.example/?q=1")
	if e != nil || len(findings) != 1 || findings[0].Status != "potential" {
		t.Fatal(findings, e)
	}
	if _, e = parseDalfox("not json", "test", "https://lab.example"); e == nil {
		t.Fatal("bad output accepted")
	}
}
