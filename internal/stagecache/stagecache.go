// Package stagecache defines integrity and fingerprint rules for resumable
// deterministic tool stages. It never persists request secrets or source bodies.
package stagecache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"anubis/internal/model"
	"anubis/internal/scope"
)

const SchemaVersion = 1

type Input struct {
	URL      string
	Identity string
	Body     []byte
}

type FingerprintInput struct {
	Stage         string
	Adapter       string
	Tool          string
	ToolVersion   string
	ToolSHA256    string
	RulesSHA256   string
	Include       []scope.Rule
	Exclude       []scope.Rule
	AllowPrivate  bool
	Methods       []string
	Options       []string
	Inputs        []Input
	HasAuth       bool
	HasStatefulIO bool
}

type Descriptor struct {
	SchemaVersion int          `json:"schema_version"`
	Stage         string       `json:"stage"`
	Adapter       string       `json:"adapter"`
	Tool          string       `json:"tool"`
	ToolVersion   string       `json:"tool_version"`
	ToolSHA256    string       `json:"tool_sha256"`
	RulesSHA256   string       `json:"rules_sha256"`
	Include       []scope.Rule `json:"include"`
	Exclude       []scope.Rule `json:"exclude"`
	AllowPrivate  bool         `json:"allow_private"`
	Methods       []string     `json:"methods"`
	Options       []string     `json:"options"`
	Inputs        []InputHash  `json:"inputs"`
}

type InputHash struct {
	URLSHA256      string `json:"url_sha256"`
	IdentitySHA256 string `json:"identity_sha256,omitempty"`
	SHA256         string `json:"sha256"`
}

// Fingerprint canonicalizes set-valued fields and hashes exact, queryless GET
// input URLs plus response bytes. It rejects inputs whose URL may contain
// runtime secrets; callers should mark authenticated/stateful stages ineligible.
func Fingerprint(in FingerprintInput) (string, int, error) {
	if strings.TrimSpace(in.Stage) == "" || strings.TrimSpace(in.Tool) == "" ||
		strings.TrimSpace(in.Adapter) == "" || strings.TrimSpace(in.ToolVersion) == "" ||
		!isSHA256(in.ToolSHA256) || !isSHA256(in.RulesSHA256) {
		return "", 0, fmt.Errorf("stage fingerprint is missing required tool or adapter provenance")
	}
	if in.HasAuth || in.HasStatefulIO {
		return "", 0, fmt.Errorf("authenticated or stateful stages cannot be fingerprinted for reuse")
	}
	inputs := make([]InputHash, 0, len(in.Inputs))
	seen := map[string]string{}
	for _, item := range in.Inputs {
		u, err := url.Parse(item.URL)
		if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", 0, fmt.Errorf("stage input URL is not an anonymous queryless HTTP(S) GET")
		}
		if len(item.Identity) > 256 || strings.ContainsAny(item.Identity, "\x00\r\n") {
			return "", 0, fmt.Errorf("stage input identity is invalid")
		}
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		if u.Path == "" {
			u.Path = "/"
		}
		canonicalURL := u.String()
		canonicalIdentity := canonicalURL + "\x00" + item.Identity
		h := sha256.Sum256(item.Body)
		bodyHash := hex.EncodeToString(h[:])
		if previous, ok := seen[canonicalIdentity]; ok {
			if previous != bodyHash {
				return "", 0, fmt.Errorf("stage input identity has conflicting response bodies")
			}
			continue
		}
		seen[canonicalIdentity] = bodyHash
		urlHash := sha256.Sum256([]byte(canonicalURL))
		inputHash := InputHash{URLSHA256: hex.EncodeToString(urlHash[:]), SHA256: bodyHash}
		if item.Identity != "" {
			identityHash := sha256.Sum256([]byte(item.Identity))
			inputHash.IdentitySHA256 = hex.EncodeToString(identityHash[:])
		}
		inputs = append(inputs, inputHash)
	}
	if len(inputs) == 0 {
		return "", 0, fmt.Errorf("stage fingerprint has no eligible inputs")
	}
	sort.Slice(inputs, func(i, j int) bool {
		if inputs[i].URLSHA256 != inputs[j].URLSHA256 {
			return inputs[i].URLSHA256 < inputs[j].URLSHA256
		}
		return inputs[i].IdentitySHA256 < inputs[j].IdentitySHA256
	})
	d := Descriptor{
		SchemaVersion: SchemaVersion,
		Stage:         in.Stage,
		Adapter:       in.Adapter,
		Tool:          in.Tool,
		ToolVersion:   in.ToolVersion,
		ToolSHA256:    strings.ToLower(in.ToolSHA256),
		RulesSHA256:   strings.ToLower(in.RulesSHA256),
		Include:       sortedRules(in.Include),
		Exclude:       sortedRules(in.Exclude),
		AllowPrivate:  in.AllowPrivate,
		Methods:       sortedUnique(in.Methods),
		Options:       sortedUnique(in.Options),
		Inputs:        inputs,
	}
	canonical, err := json.Marshal(d)
	if err != nil {
		return "", 0, err
	}
	fingerprint := sha256.Sum256(canonical)
	return hex.EncodeToString(fingerprint[:]), len(inputs), nil
}

func OutputDigest(findings []model.Finding) (string, error) {
	ordered := append([]model.Finding(nil), findings...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].ID != ordered[j].ID {
			return ordered[i].ID < ordered[j].ID
		}
		if ordered[i].URL != ordered[j].URL {
			return ordered[i].URL < ordered[j].URL
		}
		return ordered[i].Tool < ordered[j].Tool
	})
	b, err := json.Marshal(ordered)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func ValidateReuse(record model.ToolStageArtifact, fingerprint string, findings []model.Finding) error {
	if record.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported stage artifact schema")
	}
	if record.Status != "completed" || !record.Reusable {
		return fmt.Errorf("stage artifact is not reusable")
	}
	if fingerprint == "" || record.Fingerprint != fingerprint {
		return fmt.Errorf("stage fingerprint mismatch")
	}
	actual, err := OutputDigest(findings)
	if err != nil {
		return err
	}
	if !isSHA256(record.OutputSHA256) || actual != record.OutputSHA256 {
		return fmt.Errorf("stage output integrity check failed")
	}
	return nil
}

func sortedRules(rules []scope.Rule) []scope.Rule {
	out := append([]scope.Rule(nil), rules...)
	sort.Slice(out, func(i, j int) bool {
		a, _ := json.Marshal(out[i])
		b, _ := json.Marshal(out[j])
		return string(a) < string(b)
	})
	return out
}

func sortedUnique(items []string) []string {
	out := append([]string(nil), items...)
	sort.Strings(out)
	unique := out[:0]
	for _, item := range out {
		if len(unique) == 0 || unique[len(unique)-1] != item {
			unique = append(unique, item)
		}
	}
	return unique
}

func isSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
