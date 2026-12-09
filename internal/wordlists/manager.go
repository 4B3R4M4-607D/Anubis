// Package wordlists manages small, pinned upstream wordlists for explicit use.
package wordlists

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const upstream = "https://raw.githubusercontent.com/danielmiessler/SecLists"

//go:embed SecLists-LICENSE.txt
var secListsLicense []byte

const secListsLicenseSHA256 = "3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c"

type Entry struct {
	ID          string `json:"id"`
	Repository  string `json:"repository"`
	Commit      string `json:"commit"`
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	Bytes       int64  `json:"bytes"`
	Lines       int    `json:"lines"`
	Category    string `json:"category"`
	Purpose     string `json:"purpose"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
}

type Status struct {
	Entry
	Installed bool   `json:"installed"`
	Verified  bool   `json:"verified"`
	Error     string `json:"error,omitempty"`
}

type Manager struct {
	Dir     string
	Client  *http.Client
	entries []Entry // test seam; production uses the embedded pinned manifest
	baseURL string
}

// Manifest is intentionally curated. New lists must be pinned and reviewed.
var Manifest = []Entry{{
	ID: "lfi-path-test", Repository: "https://github.com/danielmiessler/SecLists",
	Commit: "00f80ec9cc39bed63ee40cf6805a6b1b77e87644",
	Path:   "Fuzzing/LFI/LFI-LFISuite-pathtotest.txt",
	SHA256: "aa19c81e1048550749dadc4b6fee70816be9e33a84587eb5e9eea5d95b1a40e8",
	Bytes:  22238, Lines: 570, Category: "fuzzing/lfi",
	Purpose: "LFI/path traversal candidate generation; does not prove file disclosure",
	License: "MIT (repository license; preserve upstream notice)", Attribution: "Daniel Miessler / SecLists",
}, {
	ID: "web-content-common", Repository: "https://github.com/danielmiessler/SecLists",
	Commit: "00f80ec9cc39bed63ee40cf6805a6b1b77e87644",
	Path:   "Discovery/Web-Content/common.txt",
	SHA256: "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a",
	Bytes:  38536, Lines: 4752, Category: "discovery/web-content",
	Purpose: "bounded GET-only content path discovery; responses are observations, not vulnerabilities",
	License: "MIT (repository license; preserve upstream notice)", Attribution: "Daniel Miessler / SecLists",
}, {
	ID: "web-parameter-names", Repository: "https://github.com/danielmiessler/SecLists",
	Commit: "00f80ec9cc39bed63ee40cf6805a6b1b77e87644",
	Path:   "Discovery/Web-Content/burp-parameter-names.txt",
	SHA256: "91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f",
	Bytes:  54157, Lines: 6453, Category: "discovery/parameters",
	Purpose: "bounded GET parameter-name candidates; accepted response differences go to built-in verifiers",
	License: "MIT (repository license; preserve upstream notice)", Attribution: "Daniel Miessler / SecLists",
}, {
	ID: "parameter-special-chars", Repository: "https://github.com/danielmiessler/SecLists",
	Commit: "00f80ec9cc39bed63ee40cf6805a6b1b77e87644",
	Path:   "Fuzzing/special-chars.txt",
	SHA256: "35d0cac8294508c83d31bcdbd263464c78064ea719be4e5a54ce96f4f24d327c",
	Bytes:  64, Lines: 32, Category: "fuzzing/parameter-value",
	Purpose: "opt-in single-character GET parameter robustness candidates; response changes are leads for deterministic verification",
	License: "MIT (repository license; preserve upstream notice)", Attribution: "Daniel Miessler / SecLists",
}, {
	ID: "xss-polyglot-ultimate", Repository: "https://github.com/danielmiessler/SecLists",
	Commit: "00f80ec9cc39bed63ee40cf6805a6b1b77e87644",
	Path:   "Fuzzing/XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt",
	SHA256: "d6f617a3d1eb534319b789f95e32afb75dbcffd1a5b08f96d8b325e4be260942",
	Bytes:  145, Lines: 1, Category: "fuzzing/xss",
	Purpose: "single alert-only reflection candidate; stable raw reflection is a lead for Dalfox, never a finding",
	License: "MIT (repository license; preserve upstream notice)", Attribution: "Daniel Miessler / SecLists",
}}

func (m Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (m Manager) manifest() []Entry {
	if m.entries != nil {
		return m.entries
	}
	return Manifest
}

func (m Manager) path(e Entry) string { return filepath.Join(m.Dir, e.ID+".txt") }

func (m Manager) List() []Status {
	entries := m.manifest()
	out := make([]Status, 0, len(entries))
	for _, e := range entries {
		s := Status{Entry: e}
		info, err := os.Lstat(m.path(e))
		if err == nil {
			s.Installed = true
			if !info.Mode().IsRegular() || info.Size() != e.Bytes || info.Mode().Perm()&0077 != 0 {
				s.Error = "installed file type, size or permissions mismatch"
			} else if err = m.Verify(e.ID); err != nil {
				s.Error = err.Error()
			} else {
				s.Verified = true
			}
		} else if !os.IsNotExist(err) {
			s.Error = err.Error()
		}
		out = append(out, s)
	}
	return out
}

func (m Manager) entry(id string) (Entry, error) {
	for _, e := range m.manifest() {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, fmt.Errorf("unknown curated wordlist %q", id)
}

func (m Manager) Verify(id string) error {
	e, err := m.entry(id)
	if err != nil {
		return err
	}
	licensePath := filepath.Join(m.Dir, "SecLists-LICENSE.txt")
	licenseInfo, err := os.Lstat(licensePath)
	if err != nil {
		return fmt.Errorf("SecLists license notice: %w", err)
	}
	if !licenseInfo.Mode().IsRegular() || licenseInfo.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("SecLists license notice is not a regular file")
	}
	licenseBytes, err := os.ReadFile(licensePath)
	if err != nil {
		return err
	}
	licenseHash := sha256.Sum256(licenseBytes)
	if hex.EncodeToString(licenseHash[:]) != secListsLicenseSHA256 {
		return fmt.Errorf("SecLists license notice failed integrity check")
	}
	info, err := os.Lstat(m.path(e))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != e.Bytes || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s: file type or size does not match pinned manifest", id)
	}
	b, err := os.ReadFile(m.path(e))
	if err != nil {
		return err
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != e.SHA256 {
		return fmt.Errorf("%s: SHA-256 does not match pinned manifest", id)
	}
	return nil
}

// Candidates returns a deterministic, de-duplicated and filtered prefix from a
// verified list. It never performs HTTP requests. The operator supplies both a
// substring filter and a hard candidate limit at the request-file boundary.
func (m Manager) Candidates(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	return m.selectCandidates(id, contains, limit, func(candidate string) (string, bool) {
		if len(candidate) > 16384 || strings.ContainsRune(candidate, '\x00') || isEvasionCandidate(candidate) {
			return "", false
		}
		return candidate, true
	})
}

// ContentPaths selects plain relative web paths from a verified list. It strips
// at most one leading slash and rejects traversal, encodings, queries and URL-like
// strings before returning any candidate to the scanner.
func (m Manager) ContentPaths(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	return m.selectCandidates(id, contains, limit, NormalizeContentPath)
}

// ContentPathsExact selects one exact normalized path from a verified list.
func (m Manager) ContentPathsExact(id, candidate string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	return m.selectCandidates(id, candidate, limit, NormalizeContentPath, true)
}

// ParameterNames selects syntactically valid low-impact GET parameter names.
func (m Manager) ParameterNames(id, contains string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	return m.selectCandidates(id, contains, limit, NormalizeParameterName)
}

func (m Manager) ParameterNamesExact(id, name string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	return m.selectCandidates(id, name, limit, NormalizeParameterName, true)
}

// ParameterValues returns bounded, printable, single-character candidates from
// the curated low-impact parameter-value corpus. Multi-character payloads are
// deliberately rejected by this selector.
func (m Manager) ParameterValues(id, contains, exact string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	e, err := m.entry(id)
	if err != nil {
		return
	}
	if id != "parameter-special-chars" || (contains != "" && exact != "") || len(contains) > 1 || len(exact) > 1 || limit < 1 || limit > 1000 {
		err = fmt.Errorf("parameter value fuzzing requires the curated single-character list and max_candidates 1..25")
		return
	}
	if err = m.Verify(id); err != nil {
		return
	}
	b, readErr := os.ReadFile(m.path(e))
	if readErr != nil {
		err = readErr
		return
	}
	digest = e.SHA256
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(b), "\n") {
		candidate := strings.TrimSuffix(line, "\r")
		if candidate == "" {
			continue
		}
		input++
		if len(candidate) != 1 || candidate[0] < 0x21 || candidate[0] > 0x7e {
			filtered++
			continue
		}
		if contains != "" && !strings.Contains(candidate, contains) || exact != "" && candidate != exact {
			filtered++
			continue
		}
		if seen[candidate] {
			deduplicated++
			continue
		}
		seen[candidate] = true
		selected = append(selected, candidate)
	}
	if len(selected) > limit {
		limited = len(selected) - limit
		selected = selected[:limit]
	}
	return
}

// XSSPayloads exposes only the individually reviewed, one-entry, alert-only
// SecLists polyglot. It is a lead generator for Dalfox, never a finding source.
func (m Manager) XSSPayloads(id string, limit int) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	if id != "xss-polyglot-ultimate" || limit != 1 {
		err = fmt.Errorf("XSS candidate selection requires the reviewed xss-polyglot-ultimate list and max_candidates 1")
		return
	}
	e, err := m.entry(id)
	if err != nil {
		return
	}
	if err = m.Verify(id); err != nil {
		return
	}
	b, readErr := os.ReadFile(m.path(e))
	if readErr != nil {
		err = readErr
		return
	}
	input = 1
	candidate := strings.TrimSuffix(string(b), "\n")
	if !safeXSSPolyglot(candidate) {
		filtered = 1
		return
	}
	selected = []string{candidate}
	digest = e.SHA256
	return
}

func safeXSSPolyglot(candidate string) bool {
	lower := strings.ToLower(candidate)
	if len(candidate) != 144 || strings.ContainsAny(candidate, "\r\n\x00") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "cookie") || strings.Contains(lower, "fetch") ||
		strings.Contains(lower, "xmlhttprequest") || strings.Contains(lower, "localstorage") ||
		strings.Contains(lower, "sessionstorage") {
		return false
	}
	return strings.Contains(lower, "javascript:") && strings.Contains(lower, "onclick=alert()") && strings.Contains(lower, "onload=alert()")
}

func (m Manager) selectCandidates(id, contains string, limit int, normalize func(string) (string, bool), exact ...bool) (selected []string, input, deduplicated, filtered, limited int, digest string, err error) {
	e, err := m.entry(id)
	if err != nil {
		return
	}
	if (contains == "" && id != "web-content-common") || len(contains) > 4096 || strings.ContainsAny(contains, "\r\n\x00") || limit < 1 || limit > 1000 {
		err = fmt.Errorf("candidate filter is required except for web-content-common discovery; limit must be 1..1000")
		return
	}
	if err = m.Verify(id); err != nil {
		return
	}
	b, readErr := os.ReadFile(m.path(e))
	if readErr != nil {
		err = readErr
		return
	}
	seen := make(map[string]bool)
	filteredValues := make([]string, 0)
	for _, line := range strings.Split(string(b), "\n") {
		candidate := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if candidate == "" || strings.HasPrefix(candidate, "#") {
			continue
		}
		input++
		normalized, ok := normalize(candidate)
		matches := strings.Contains(normalized, contains)
		if len(exact) > 0 && exact[0] {
			matches = normalized == contains
		}
		if !ok || !matches {
			filtered++
			continue
		}
		if seen[normalized] {
			deduplicated++
			continue
		}
		seen[normalized] = true
		filteredValues = append(filteredValues, normalized)
	}
	if len(filteredValues) > limit {
		limited = len(filteredValues) - limit
		filteredValues = filteredValues[:limit]
	}
	selected = filteredValues
	digest = e.SHA256
	return
}

func NormalizeContentPath(candidate string) (string, bool) {
	if strings.HasPrefix(candidate, "/") {
		candidate = strings.TrimPrefix(candidate, "/")
		if strings.HasPrefix(candidate, "/") {
			return "", false
		}
	}
	trailingSlash := strings.HasSuffix(candidate, "/")
	clean := strings.TrimSuffix(candidate, "/")
	if clean == "" || len(clean) > 16384 || path.Clean(clean) != clean {
		return "", false
	}
	for _, r := range clean {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._-/", r)) {
			return "", false
		}
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		stem := strings.TrimSuffix(strings.ToLower(part), path.Ext(part))
		for _, action := range []string{"delete", "remove", "destroy", "reset", "logout", "logoff", "signout", "unsubscribe", "purge", "shutdown", "restart", "reboot", "disable", "deactivate", "drop", "truncate", "create", "update", "save", "submit", "send", "publish", "approve", "enable", "activate", "confirm", "execute", "run", "install", "uninstall", "upload", "import", "register", "subscribe", "vote", "purchase", "checkout", "transfer", "pay", "charge"} {
			if strings.HasPrefix(stem, action) {
				return "", false
			}
		}
	}
	if trailingSlash {
		clean += "/"
	}
	return clean, true
}

var blockedParameterNameTokens = map[string]struct{}{
	"action": {}, "delete": {}, "remove": {}, "destroy": {}, "reset": {}, "logout": {}, "logoff": {}, "signout": {},
	"create": {}, "update": {}, "save": {}, "submit": {}, "send": {}, "publish": {}, "approve": {}, "enable": {},
	"activate": {}, "confirm": {}, "execute": {}, "install": {}, "uninstall": {}, "upload": {}, "import": {},
	"register": {}, "subscribe": {}, "vote": {}, "purchase": {}, "checkout": {}, "transfer": {}, "charge": {},
	"drop": {}, "truncate": {}, "disable": {}, "deactivate": {}, "restart": {}, "reboot": {}, "shutdown": {},
	"cancel": {}, "export": {}, "download": {}, "command": {}, "exec": {}, "shell": {}, "template": {}, "include": {},
	"password": {}, "passwd": {}, "secret": {}, "token": {}, "csrf": {}, "auth": {}, "login": {}, "credential": {}, "key": {},
	"session": {}, "cookie": {}, "admin": {}, "file": {}, "path": {}, "url": {}, "host": {}, "server": {}, "endpoint": {},
	"proxy": {}, "target": {}, "source": {}, "destination": {}, "callback": {}, "email": {},
	"phone": {}, "address": {}, "account": {}, "permission": {}, "amount": {}, "quantity": {}, "payment": {}, "cart": {},
	"user": {}, "firstname": {}, "lastname": {}, "username": {}, "role": {}, "price": {}, "order": {}, "transaction": {},
}

func NormalizeParameterName(candidate string) (string, bool) {
	if len(candidate) == 0 || len(candidate) > 512 || !((candidate[0] >= 'a' && candidate[0] <= 'z') || (candidate[0] >= 'A' && candidate[0] <= 'Z')) {
		return "", false
	}
	for _, r := range candidate {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return "", false
		}
	}
	tokens := parameterNameTokens(candidate)
	for _, token := range tokens {
		if _, blocked := blockedParameterNameTokens[token]; blocked {
			return "", false
		}
	}
	// Keep rejecting compact lower-case compounds such as "adminpass" and
	// "filename", which cannot be reliably split into words. Exempt only the
	// three audited lexical collisions that the old substring filter rejected:
	// profile/file, author/auth and monkey/key. A separately-tokenized risky
	// component (for example profileFile) was already rejected above.
	for term := range blockedParameterNameTokens {
		if strings.Contains(strings.ToLower(candidate), term) && !safeParameterCollision(term, tokens) {
			return "", false
		}
	}
	return candidate, true
}

func safeParameterCollision(blocked string, tokens []string) bool {
	if blocked == "file" {
		for _, token := range tokens {
			if token == "profile" {
				return true
			}
		}
	}
	if blocked == "auth" {
		for _, token := range tokens {
			if token == "author" {
				return true
			}
		}
	}
	if blocked == "key" {
		for _, token := range tokens {
			if token == "monkey" {
				return true
			}
		}
	}
	return false
}

// parameterNameTokens splits separators and common camelCase/acronym boundaries
// so safety checks match semantic words without rejecting unrelated substrings
// (for example, "profile" because it contains "file").
func parameterNameTokens(name string) []string {
	runes := []rune(name)
	var tokens []string
	start := 0
	for i := 1; i < len(runes); i++ {
		prev, current := runes[i-1], runes[i]
		if prev == '_' || prev == '-' {
			if start < i-1 {
				tokens = append(tokens, strings.ToLower(string(runes[start:i-1])))
			}
			start = i
			continue
		}
		if current == '_' || current == '-' {
			if start < i {
				tokens = append(tokens, strings.ToLower(string(runes[start:i])))
			}
			start = i + 1
			continue
		}
		if isUpperASCII(current) && (isLowerASCII(prev) || (isUpperASCII(prev) && i+1 < len(runes) && isLowerASCII(runes[i+1]))) {
			if start < i {
				tokens = append(tokens, strings.ToLower(string(runes[start:i])))
			}
			start = i
		}
	}
	if start < len(runes) {
		tokens = append(tokens, strings.ToLower(string(runes[start:])))
	}
	return tokens
}

func isUpperASCII(r rune) bool { return r >= 'A' && r <= 'Z' }
func isLowerASCII(r rune) bool { return r >= 'a' && r <= 'z' }

// isEvasionCandidate omits encoded and obfuscated traversal variants from the
// automatic profile. Plain path candidates remain available for explicit checks.
func isEvasionCandidate(candidate string) bool {
	if strings.ContainsAny(candidate, "%\\;\r\n") {
		return true
	}
	lower := strings.ToLower(candidate)
	return strings.Contains(lower, "....//") || strings.Contains(lower, "..././") || strings.Contains(lower, "..;/")
}

func (m Manager) Install(ctx context.Context, id string) error {
	e, err := m.entry(id)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(m.Dir, 0700); err != nil {
		return err
	}
	licenseHash := sha256.Sum256(secListsLicense)
	if hex.EncodeToString(licenseHash[:]) != secListsLicenseSHA256 {
		return fmt.Errorf("bundled SecLists license notice failed integrity check")
	}
	if err = atomicWrite(filepath.Join(m.Dir, "SecLists-LICENSE.txt"), secListsLicense, 0600); err != nil {
		return fmt.Errorf("install SecLists license notice: %w", err)
	}
	base := upstream
	if m.baseURL != "" {
		base = m.baseURL
	}
	url := base + "/" + e.Commit + "/" + e.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "anubis-wordlists/0.2")
	resp, err := m.client().Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", id, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(m.Dir, ".wordlist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, e.Bytes+1))
	if copyErr != nil {
		tmp.Close()
		return copyErr
	}
	if n != e.Bytes {
		tmp.Close()
		return fmt.Errorf("download %s: expected %d bytes, received %d", id, e.Bytes, n)
	}
	if hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		tmp.Close()
		return fmt.Errorf("download %s: SHA-256 mismatch; pinned content was not installed", id)
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, m.path(e)); err != nil {
		return err
	}
	return nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wordlist-meta-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err = tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (e Entry) RawURL() string {
	return upstream + "/" + e.Commit + "/" + strings.TrimPrefix(e.Path, "/")
}

func WriteManifest(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Manifest)
}
