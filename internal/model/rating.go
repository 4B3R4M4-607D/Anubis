package model

import (
	"math"
	"slices"
	"strconv"
	"strings"

	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"
)

type CVSSRating struct {
	Score   float64 `json:"score"`
	Vector  string  `json:"vector,omitempty"`
	Version string  `json:"version,omitempty"`
}

// AdvisoryCVSS computes a base score from a supported vector. An advisory
// score with no vector is kept as reported data with an unspecified version.
func AdvisoryCVSS(vector, reported string) *CVSSRating {
	vector = strings.TrimSpace(vector)
	version, _, _ := strings.Cut(vector, "/")
	switch version {
	case "CVSS:3.0":
		if parsed, err := cvss30.ParseVector(vector); err == nil {
			return &CVSSRating{Score: parsed.BaseScore(), Vector: baseVector(parsed.Vector(), 8), Version: "3.0"}
		}
	case "CVSS:3.1":
		if parsed, err := cvss31.ParseVector(vector); err == nil {
			return &CVSSRating{Score: parsed.BaseScore(), Vector: baseVector(parsed.Vector(), 8), Version: "3.1"}
		}
	case "CVSS:4.0":
		if parsed, err := cvss40.ParseVector(vector); err == nil {
			base := baseVector(parsed.Vector(), 11)
			if parsed, err = cvss40.ParseVector(base); err == nil {
				return &CVSSRating{Score: parsed.Score(), Vector: base, Version: "4.0"}
			}
		}
	case "":
		if score, err := strconv.ParseFloat(strings.TrimSpace(reported), 64); err == nil && validCVSSScore(score) {
			return &CVSSRating{Score: score}
		}
	}
	return nil
}

func baseVector(vector string, metrics int) string {
	parts := strings.SplitN(vector, "/", metrics+2)
	return strings.Join(parts[:min(len(parts), metrics+1)], "/")
}

func validCVSSScore(score float64) bool {
	return score >= 0 && score <= 10 && math.Abs(score*10-math.Round(score*10)) < 1e-9
}

// RateFinding adds reporting metadata without changing the detection verdict.
func RateFinding(f Finding) Finding {
	f.Severity = strings.ToLower(strings.TrimSpace(f.Severity))
	switch f.Severity {
	case "informational":
		f.Severity = "info"
	case "critical", "high", "medium", "low", "none", "info":
	default:
		f.Severity = "unrated"
	}
	f.SeverityBasis = "assessment"
	if f.Severity == "unrated" {
		f.SeverityBasis = ""
	}
	if f.CVSS != nil && validCVSSScore(f.CVSS.Score) {
		f.SeverityBasis = "reported score"
		if f.CVSS.Vector != "" {
			f.SeverityBasis = "CVSS base score"
		}
		switch score := f.CVSS.Score; {
		case score >= 9:
			f.Severity = "critical"
		case score >= 7:
			f.Severity = "high"
		case score >= 4:
			f.Severity = "medium"
		case score > 0:
			f.Severity = "low"
		default:
			f.Severity = "none"
		}
	} else {
		f.CVSS = nil
	}

	switch f.Status {
	case "verified":
		f.Confidence = "certain"
	case "potential":
		if f.Confidence != "firm" {
			f.Confidence = "tentative"
		}
		f.NeedsManualCheck = true
	default:
		f.Confidence = ""
	}
	return f
}

func RatedFindings(findings []Finding) []Finding {
	rated := slices.Clone(findings)
	for i, f := range rated {
		rated[i] = RateFinding(f)
	}
	return rated
}

func SeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	case "none":
		return 5
	default:
		return 6
	}
}

func SortFindingsBySeverity(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int { return SeverityRank(a.Severity) - SeverityRank(b.Severity) })
}
