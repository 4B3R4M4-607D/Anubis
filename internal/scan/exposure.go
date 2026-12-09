package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Exposure probes are verified disclosures: a positive signature, a soft-404
// control that differs, and a repeated identical response. A body is never
// echoed into evidence because the disclosed file may itself hold credentials.
type fileProbe struct {
	path     string
	title    string
	severity string
	evidence string
	// observationOnly means retrieval is reproducible, but the artifact's
	// sensitivity or security impact is not established by its file signature.
	observationOnly bool
	match           func([]byte) bool
	// detail adds bounded, non-secret facts (for example a source count) so the
	// operator can judge value without reproducing file contents.
	detail func([]byte) string
}

var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var gitRepositoryVersion = regexp.MustCompile(`^repositoryformatversion\s*=\s*[01]$`)

// Git reflog lines are "<old> <new> <ident> <epoch> <tz>\t<message>". Requiring the
// two object ids pins a real reflog and rejects prose or a random hex string.
var gitReflog = regexp.MustCompile(`(?m)^[0-9a-f]{40} [0-9a-f]{40} .+ <[^<>\s]+@[^<>\s]+> [0-9]{9,12} [+-][0-9]{4}\t`)

func gitReflogSignature(body []byte) bool {
	if len(body) == 0 || len(body) > 512<<10 {
		return false
	}
	// A reflog legitimately contains "<email>", so angle brackets alone cannot be
	// a decoy test; an HTML document is.
	lower := bytes.ToLower(body)
	if bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<!doctype")) || bytes.Contains(lower, []byte("<body")) {
		return false
	}
	return gitReflog.Match(body)
}

// An htpasswd entry is "user:<crypt hash>". Plain prose with a colon does not match.
var htpasswdHash = regexp.MustCompile(`(?m)^[A-Za-z0-9._@-]{1,64}:(\$apr1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22}|\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\{SHA\}[A-Za-z0-9+/=]{20,}|\$[156]\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22})`)

func htpasswdSignature(body []byte) bool {
	if len(body) == 0 || len(body) > 256<<10 || bytes.ContainsAny(body, "<>") {
		return false
	}
	return htpasswdHash.Match(body)
}

// A private key block is unambiguous. Only the key type is ever reported; the
// material itself must never be reproduced in evidence.
var privateKeyBlock = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)

func privateKeySignature(body []byte) bool {
	return len(body) > 0 && len(body) <= 256<<10 && privateKeyBlock.Match(body) && bytes.Contains(body, []byte("-----END"))
}

// A dotenv body is KEY=value lines. HTML error pages, JSON blobs and prose are
// rejected, so a plain 200 cannot be reported as a configuration disclosure.
func dotenvSignature(body []byte) bool {
	if len(body) == 0 || len(body) > 64<<10 || bytes.ContainsAny(body, "<>") {
		return false
	}
	assignments := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, _, ok := strings.Cut(line, "=")
		if !ok || !envKey.MatchString(strings.TrimSpace(key)) {
			return false
		}
		assignments++
	}
	return assignments >= 2
}

func gitConfigSignature(body []byte) bool {
	if len(body) >= 128<<10 || bytes.ContainsAny(body, "<>") {
		return false
	}
	section := ""
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
		}
		if section == "[core]" && gitRepositoryVersion.MatchString(line) {
			return true
		}
	}
	return false
}

// dsStoreSignature validates enough of the buddy allocator and DSDB master block
// to reject files that merely copy the eight-byte magic. The format is reverse
// engineered; this is a conservative structural check, not a complete parser.
func dsStoreSignature(body []byte) bool {
	if len(body) < 36 || len(body) > maxBody*4 || !bytes.Equal(body[:8], []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'}) {
		return false
	}
	allocatorOffset := int64(binary.BigEndian.Uint32(body[8:12]))
	allocatorSize := int64(binary.BigEndian.Uint32(body[12:16]))
	if allocatorOffset != int64(binary.BigEndian.Uint32(body[16:20])) || allocatorSize < 16 {
		return false
	}
	allocatorStart := int64(4) + allocatorOffset // offsets are relative to byte 4
	if allocatorStart < 36 || allocatorStart > int64(len(body)) || allocatorSize > int64(len(body))-allocatorStart {
		return false
	}
	allocatorEnd := allocatorStart + allocatorSize
	read32 := func(offset int64) (uint32, bool) {
		if offset < allocatorStart || offset+4 > allocatorEnd {
			return 0, false
		}
		return binary.BigEndian.Uint32(body[offset : offset+4]), true
	}
	nblocks, ok := read32(allocatorStart)
	if !ok || nblocks == 0 || nblocks > 65536 {
		return false
	}
	unknown, ok := read32(allocatorStart + 4)
	if !ok || unknown != 0 {
		return false
	}
	blocksStart := allocatorStart + 8
	blocksBytes := int64(nblocks) * 4
	if blocksStart+blocksBytes > allocatorEnd {
		return false
	}
	paddingBlocks := (256 - nblocks%256) % 256
	directoryCountOffset := blocksStart + blocksBytes + int64(paddingBlocks)*4
	directoryCount, ok := read32(directoryCountOffset)
	if !ok || directoryCount == 0 || directoryCount > 4096 {
		return false
	}
	cursor := directoryCountOffset + 4
	var dsdbBlock uint32
	foundDSDB := false
	for range int(directoryCount) {
		if cursor >= allocatorEnd {
			return false
		}
		nameLen := int64(body[cursor])
		cursor++
		if nameLen == 0 || cursor+nameLen+4 > allocatorEnd {
			return false
		}
		name := body[cursor : cursor+nameLen]
		blockIndex := binary.BigEndian.Uint32(body[cursor+nameLen : cursor+nameLen+4])
		if blockIndex >= nblocks {
			return false
		}
		if bytes.Equal(name, []byte("DSDB")) {
			dsdbBlock, foundDSDB = blockIndex, true
		}
		cursor += nameLen + 4
	}
	if !foundDSDB {
		return false
	}
	packedOffset := int64(binary.BigEndian.Uint32(body[blocksStart+int64(dsdbBlock)*4 : blocksStart+int64(dsdbBlock+1)*4]))
	blockOffset := (packedOffset >> 5) * 32
	blockSize := int64(1) << (packedOffset & 31)
	masterStart := int64(4) + blockOffset + 4 // block offsets are relative to byte 4
	if blockOffset == 0 || masterStart < 36 || masterStart > int64(len(body)) || blockSize < 20 || blockSize > int64(len(body))-masterStart {
		return false
	}
	rootBlock := binary.BigEndian.Uint32(body[masterStart : masterStart+4])
	pageSize := binary.BigEndian.Uint32(body[masterStart+16 : masterStart+20])
	return rootBlock < nblocks && pageSize >= 512 && pageSize <= 65536 && pageSize&(pageSize-1) == 0
}

func gitHeadsSignature(body []byte) bool {
	return len(body) <= 256 && gitHEAD.Match(body)
}

// A JavaScript source map is a JSON object carrying "mappings" plus "sources" or
// "file". Disclosing a vendored library's map is low value, so severity stays low
// and the evidence reports only the source count, never source text.
func sourceMapSignature(body []byte) bool {
	_, ok := sourceMapStats(body)
	return ok
}

func sourceMapStats(body []byte) (int, bool) {
	if len(body) == 0 || len(body) > maxBody*4 || body[0] != '{' {
		return 0, false
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return 0, false
	}
	var version int
	var mappings string
	if json.Unmarshal(doc["version"], &version) != nil || version != 3 || json.Unmarshal(doc["mappings"], &mappings) != nil || string(doc["mappings"]) == "null" {
		return 0, false
	}
	if _, ok := doc["mappings"]; !ok {
		return 0, false
	}
	_, sources := doc["sources"]
	_, file := doc["file"]
	if !sources && !file {
		return 0, false
	}
	count := 0
	if raw, ok := doc["sources"]; ok {
		var list []string
		if json.Unmarshal(raw, &list) != nil || string(raw) == "null" {
			return 0, false
		}
		count = len(list)
	}
	return count, true
}

func sourceMapDetail(body []byte) string {
	count, ok := sourceMapStats(body)
	if !ok || count == 0 {
		return ""
	}
	return fmt.Sprintf("The map lists %d source entries; confirm whether application code is included, because vendored library maps carry little risk.", count)
}

const sourceMapEmbeddedSourceLimit = 100
const sourceMapEmbeddedBytesLimit = 16 << 20

type embeddedJavaScriptSource struct {
	Index   int
	Path    string
	Content string
}

// sourceMapJavaScriptSources returns only inline JavaScript sources. It never
// fetches a source path from a map; all bytes come from the already verified map
// response and remain subject to the engine's global JavaScript byte budget.
func sourceMapJavaScriptSources(body []byte) ([]embeddedJavaScriptSource, bool) {
	if !sourceMapSignature(body) {
		return nil, false
	}
	var doc struct {
		Sources        []string  `json:"sources"`
		SourcesContent []*string `json:"sourcesContent"`
	}
	if json.Unmarshal(body, &doc) != nil || len(doc.SourcesContent) == 0 {
		return nil, false
	}
	limitHit := len(doc.Sources) > sourceMapEmbeddedSourceLimit || len(doc.SourcesContent) > sourceMapEmbeddedSourceLimit
	count := len(doc.Sources)
	if count > len(doc.SourcesContent) {
		count = len(doc.SourcesContent)
	}
	if count > sourceMapEmbeddedSourceLimit {
		count = sourceMapEmbeddedSourceLimit
	}
	var total int
	items := make([]embeddedJavaScriptSource, 0, count)
	for i := 0; i < count; i++ {
		content := doc.SourcesContent[i]
		if content == nil || *content == "" || !isJavaScriptSourcePath(doc.Sources[i]) {
			continue
		}
		if len(*content) > sourceMapEmbeddedBytesLimit-total {
			limitHit = true
			break
		}
		total += len(*content)
		items = append(items, embeddedJavaScriptSource{Index: i, Path: doc.Sources[i], Content: *content})
	}
	if len(doc.Sources) != len(doc.SourcesContent) {
		limitHit = true
	}
	return items, limitHit
}

func isJavaScriptSourcePath(raw string) bool {
	ext := strings.ToLower(path.Ext(strings.SplitN(raw, "?", 2)[0]))
	switch ext {
	case ".js", ".mjs", ".cjs", ".jsx":
		return true
	default:
		return false
	}
}

func sourceMapInputURL(mapURL string, index int, sourcePath string) string {
	h := sha256.Sum256([]byte(sourcePath))
	u, err := url.Parse(mapURL)
	if err != nil {
		return mapURL + "#anubis-source-" + strconv.Itoa(index) + "-" + hex.EncodeToString(h[:4])
	}
	u.Fragment = "anubis-source-" + strconv.Itoa(index) + "-" + hex.EncodeToString(h[:4])
	return u.String()
}

func fileProbes() []fileProbe {
	return []fileProbe{
		{path: "/.git/HEAD", title: "Git HEAD disclosure", severity: "medium", evidence: "Repeated GET returned a Git HEAD reference; a random nonexistent path returned different content. This verifies HEAD exposure in the current request context, not full repository download.", match: gitHeadsSignature},
		{path: "/.git/config", title: "Git config disclosure", severity: "medium", evidence: "Repeated GET returned a Git repository config; a random nonexistent path returned different content. Repository metadata may disclose remotes, branches and paths. Contents are not reproduced here.", match: gitConfigSignature},
		{path: "/.env", title: "Environment configuration file exposed", severity: "info", observationOnly: true, evidence: "Repeated GET returned a dotenv-formatted configuration file; a random nonexistent path returned different content. Values are intentionally withheld. File retrieval is confirmed, but sensitive values and security impact were not established.", match: dotenvSignature},
		{path: "/.DS_Store", title: "macOS .DS_Store disclosure", severity: "low", evidence: "Repeated GET returned a Finder .DS_Store header; a random nonexistent path returned different content. Directory metadata may reveal file names.", match: dsStoreSignature},
		{path: "/.git/logs/HEAD", title: "Git reflog disclosure", severity: "medium", evidence: "Repeated GET returned Git reflog entries (object ids plus committer identity); a random nonexistent path returned different content. Reflogs expose developer identities, hostnames and the history of a repository that may not be intended to be public.", match: gitReflogSignature},
		{path: "/.htpasswd", title: "Apache htpasswd-format hash file disclosure", severity: "high", evidence: "Repeated GET returned htpasswd-formatted user:hash entries; a random nonexistent path returned different content. Password hashes are present but are not reproduced here. Whether they are crackable depends on the hash scheme, which requires manual review.", match: htpasswdSignature},
		{path: "/id_rsa", title: "Private key disclosure (id_rsa)", severity: "high", evidence: "Repeated GET returned a PEM private key block; a random nonexistent path returned different content. The key material is not reproduced here. Treat the key as compromised pending operator review.", match: privateKeySignature},
		{path: "/.env.local", title: "Environment configuration file exposed (.env.local)", severity: "info", observationOnly: true, evidence: "Repeated GET returned a dotenv-formatted configuration file; a random nonexistent path returned different content. Values are intentionally withheld. File retrieval is confirmed, but sensitive values and security impact were not established.", match: dotenvSignature},
		{path: "/.env.production", title: "Environment configuration file exposed (.env.production)", severity: "info", observationOnly: true, evidence: "Repeated GET returned a dotenv-formatted configuration file; a random nonexistent path returned different content. Values are intentionally withheld. File retrieval is confirmed, but sensitive values and security impact were not established.", match: dotenvSignature},
	}
}

// controlURL builds a same-origin unguessable path in the same directory as the
// probe so a path-scoped target keeps its control request inside scope. A correct
// server answers 404; identical bytes mean soft-404 and invalidate the hit.
func (e *Engine) controlURL(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	dir := u.Path
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i+1]
	} else {
		dir = "/"
	}
	slug := strings.NewReplacer("/", "-", ".", "", "..", "").Replace(u.Path)
	slug = strings.Trim(slug, "-_")
	if slug == "" {
		slug = "probe"
	}
	u.Path = dir + "anubis-missing-" + e.result.ID + "-" + slug
	u.RawPath = ""
	u.RawQuery = ""
	return u.String()
}

// probeTarget verifies one absolute probe URL. Verification traffic uses the
// reserved budget so discovery cannot starve these checks.
func (e *Engine) probeTarget(ctx context.Context, target string, probe fileProbe) []byte {
	if ok, _ := e.policy.Allows(target); !ok {
		return nil
	}
	r, err := e.http.verify(ctx, target)
	if err != nil {
		e.fetchIssue("exposure", target, err)
		return nil
	}
	if r.Truncated || r.Status != 200 || !probe.match(r.Body) {
		return nil
	}
	control := e.controlURL(target)
	if control == "" {
		return nil
	}
	c, err := e.http.verify(ctx, control)
	if err != nil {
		e.fetchIssue("verification", target, err)
		return nil
	}
	if c.Truncated || c.Status >= 500 {
		e.issue("verification", target, "control unavailable or truncated; disclosure inconclusive")
		return nil
	}
	if bytes.Equal(c.Body, r.Body) {
		return nil
	}
	confirm, err := e.http.verify(ctx, target)
	if err != nil {
		e.fetchIssue("verification", target, err)
		return nil
	}
	if confirm.Truncated || confirm.Status != 200 || !bytes.Equal(confirm.Body, r.Body) {
		return nil
	}
	evidence := probe.evidence
	if probe.detail != nil {
		if extra := probe.detail(r.Body); extra != "" {
			evidence += " " + extra
		}
	}
	if len(e.headerNames(target)) > 0 {
		evidence += " Operator-supplied headers were used; anonymous access has not been established."
	}
	status := "verified"
	severity := probe.severity
	if probe.observationOnly {
		status = "observation"
	} else if probe.title == "JavaScript source map disclosure" {
		status = "observation"
		severity = "info"
		evidence += " Retrieval is confirmed, but public source maps may be intentional; vulnerability impact is unverified."
	}
	e.add(status, severity, probe.title, target, "", evidence)
	if probe.title == "JavaScript source map disclosure" {
		return confirm.Body
	}
	return nil
}

// exposures probes the directory that served the first HTML page, plus the origin
// root when the operator's path scope allows it. A path-scoped target such as
// /VulnerableApp/ serves its own .git or .env below that prefix, so probing only
// the origin root would silently skip every probe.
func (e *Engine) exposures(ctx context.Context, base string) {
	root, err := url.Parse(base)
	if err != nil {
		return
	}
	dir := root.Path
	if dir == "" {
		dir = "/"
	}
	if !strings.HasSuffix(dir, "/") {
		segment := dir[strings.LastIndex(dir, "/")+1:]
		if segment == "" || strings.Contains(segment, ".") {
			// A file-like page (index.html, login.php) lives in its parent directory.
			dir = dir[:strings.LastIndex(dir, "/")+1]
		} else {
			// A subdirectory-deployed app (/VulnerableApp) owns its own prefix.
			dir += "/"
		}
	}
	dirs := []string{dir}
	if dir != "/" {
		rootProbe := *root
		rootProbe.Path = "/.git/HEAD"
		if ok, _ := e.policy.Allows(rootProbe.String()); ok {
			dirs = append(dirs, "/")
		} else {
			e.issue("coverage", base, "origin-root file probes are outside the operator's path scope; disclosure checks were limited to the scoped directory, so root-level files at this origin are unassessed")
		}
	}
	for _, d := range dirs {
		for _, probe := range fileProbes() {
			target := *root
			target.Path = d + strings.TrimPrefix(probe.path, "/")
			target.RawPath = ""
			target.RawQuery = ""
			target.Fragment = ""
			e.probeTarget(ctx, target.String(), probe)
		}
	}
}

// sourceMaps runs after discovery because it needs the collected script URLs.
// Probing is bounded so a large bundle set cannot drain the verifier reserve.
func (e *Engine) sourceMaps(ctx context.Context) {
	scripts := make([]string, 0, len(e.JavaScript))
	for raw := range e.JavaScript {
		scripts = append(scripts, raw)
	}
	sort.Strings(scripts)
	const limit = 1000
	if len(scripts) > limit {
		e.issue("coverage", "", "source-map probes limited to the first 1000 collected scripts")
		scripts = scripts[:limit]
	}
	probe := fileProbe{title: "JavaScript source map disclosure", severity: "low", evidence: "Repeated GET returned a JavaScript source map (mappings plus sources/file); a random nonexistent path returned different content. The map is public; treat original-source recovery as unverified until reviewed.", match: sourceMapSignature, detail: sourceMapDetail}
	for _, raw := range scripts {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if u.Path == "" || strings.HasSuffix(u.Path, "/") {
			continue
		}
		u.Path += ".map"
		u.RawPath = ""
		body := e.probeTarget(ctx, u.String(), probe)
		if len(body) == 0 {
			continue
		}
		sources, limited := sourceMapJavaScriptSources(body)
		if limited {
			e.issue("coverage", u.String(), "source-map embedded JavaScript extraction reached its source-count or byte limit")
		}
		for _, source := range sources {
			rawInput := sourceMapInputURL(u.String(), source.Index, source.Path)
			if _, duplicate := e.JavaScript[rawInput]; duplicate {
				continue
			}
			if e.jsBytes+len(source.Content) > 64<<20 {
				e.issue("coverage", u.String(), "static JavaScript budget of 64 MiB reached while reading source-map contents")
				break
			}
			e.JavaScript[rawInput] = []byte(source.Content)
			e.jsBytes += len(source.Content)
		}
	}
}
