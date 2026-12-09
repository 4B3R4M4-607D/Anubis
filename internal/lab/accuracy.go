package lab

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"anubis/internal/model"
	"anubis/internal/scan"
)

type detectorLabel struct {
	verdict string
	title   string
	stage   string
}

var detectors = map[string]detectorLabel{
	"git-head":        {verdict: "verified", title: "Git HEAD disclosure"},
	"redirect":        {verdict: "verified", title: "Parameter-controlled external HTTP redirect"},
	"html-reflection": {verdict: "potential", title: "Unescaped HTML input reflection"},
	"api-json-echo":   {verdict: "observation", title: "JSON request input reflection"},
	"access":          {stage: "access"},
	"availability":    {stage: "availability"},
	"dotenv":          {verdict: "observation", title: "Environment configuration file exposed"},
	"git-config":      {verdict: "verified", title: "Git config disclosure"},
	"ds-store":        {verdict: "verified", title: ".DS_Store disclosure"},
	"source-map":      {verdict: "observation", title: "source map disclosure"},
	"git-reflog":      {verdict: "verified", title: "Git reflog disclosure"},
	"htpasswd":        {verdict: "verified", title: "htpasswd-format hash file disclosure"},
	"private-key":     {verdict: "verified", title: "Private key disclosure"},
	"js-key-material": {verdict: "observation", title: "JavaScript key material"},
	"sqli-error":      {verdict: "verified", title: "Error-based SQL injection"},
	"sqli-boolean":    {verdict: "potential", title: "Boolean-based SQL injection differential"},
}

type DetectorAccuracy struct {
	Verdict string `json:"verdict"`
	Matrix  Matrix `json:"matrix"`
}

type BenchmarkBuild struct {
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	BuildDate    string `json:"build_date"`
	BinarySHA256 string `json:"binary_sha256"`
}

func (d detectorLabel) observe(c Case, r model.Result) (expected, actual bool) {
	if d.stage != "" {
		for _, want := range c.ExpectIssues {
			expected = expected || want.Stage == d.stage
		}
		for _, issue := range r.Issues {
			actual = actual || issue.Stage == d.stage
		}
		return expected, actual
	}

	switch d.verdict {
	case "verified":
		expected = c.ExpectedVerified > 0
	case "potential":
		expected = c.ExpectedPotential > 0
	case "observation":
		for _, want := range c.ExpectFindings {
			expected = expected || want.Status == d.verdict && strings.Contains(want.TitleContains, d.title)
		}
	}
	for _, f := range r.Findings {
		actual = actual || f.Status == d.verdict && strings.Contains(f.Title, d.title)
	}
	return expected, actual
}

func benchmarkCorpusHash(cases []Case) (string, error) {
	type fixture struct {
		Case
		Variant  string
		Requests []scan.RequestSpec
	}
	inputs := make([]fixture, 0, len(cases))
	for _, c := range cases {
		inputs = append(inputs, fixture{Case: c, Variant: c.Variant, Requests: c.Requests})
	}
	encoded, err := json.Marshal(inputs)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
