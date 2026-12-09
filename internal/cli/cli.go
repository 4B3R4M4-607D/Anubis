package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"

	"anubis/internal/config"
	"anubis/internal/scope"
	"anubis/internal/store"
	"anubis/internal/toolchain"
	"anubis/internal/webui"
)

// Version, Commit and BuildDate are stamped at build time by the Makefile so a
// distributed binary can be tied back to an exact source revision.
var (
	Version   = "0.2.0-beta.8"
	Commit    = "unknown"
	BuildDate = "unknown"
)

func Run(ctx context.Context, args []string, out, errOut io.Writer) error {
	global := flag.NewFlagSet("anubis", flag.ContinueOnError)
	global.SetOutput(errOut)
	home := global.String("home", "", "private engagement data directory (or ANUBIS_HOME); managed plugins are shared")
	global.Usage = func() { fmt.Fprintln(out, usage) }
	if e := global.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	args = global.Args()
	if len(args) == 0 {
		fmt.Fprintln(out, usage)
		return nil
	}
	switch args[0] {
	case "version":
		if len(args) > 1 && args[1] == "--json" {
			return json.NewEncoder(out).Encode(map[string]string{"version": Version, "commit": Commit, "build_date": BuildDate, "go": runtime.Version(), "cpu_workers": fmt.Sprint(runtime.GOMAXPROCS(0))})
		}
		if len(args) > 1 {
			return fmt.Errorf("usage: anubis version [--json]")
		}
		fmt.Fprintf(out, "anubis %s commit=%s built=%s go=%s cpu_workers=%d\n", Version, Commit, BuildDate, runtime.Version(), runtime.GOMAXPROCS(0))
		return nil
	case "help":
		fmt.Fprintln(out, usage)
		return nil
	case "scope":
		return scopeCommand(args[1:], out, errOut)
	case "inventory":
		return inventoryCommand(ctx, args[1:], out, errOut)
	}
	paths, e := config.Resolve(*home)
	if e != nil {
		return e
	}
	switch args[0] {
	case "init", "doctor", "scans", "scan", "serve", "benchmark", "plugins", "templates", "oast", "wordlists", "auth":
	default:
		return fmt.Errorf("unknown or not implemented command %q; run anubis help", args[0])
	}
	if args[0] == "scans" && (len(args) != 2 || args[1] != "list") {
		return fmt.Errorf("usage: anubis scans list")
	}
	if args[0] == "init" && len(args) != 1 {
		return fmt.Errorf("usage: anubis init")
	}
	if e = paths.Ensure(); e != nil {
		return e
	}
	if args[0] == "auth" {
		if len(args) < 2 || args[1] != "set" {
			return fmt.Errorf("usage: anubis auth set --user NAME --password-stdin")
		}
		fs := flag.NewFlagSet("auth set", flag.ContinueOnError)
		fs.SetOutput(errOut)
		user := fs.String("user", "", "login username")
		passwordStdin := fs.Bool("password-stdin", false, "read password from stdin")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || !*passwordStdin {
			return fmt.Errorf("usage: anubis auth set --user NAME --password-stdin")
		}
		password, err := bufio.NewReader(io.LimitReader(os.Stdin, 2048)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if err := webui.SetCredentials(paths.Root, *user, strings.TrimRight(password, "\r\n")); err != nil {
			return err
		}
		fmt.Fprintln(out, "UI credentials saved")
		return nil
	}
	db, e := store.Open(paths.Database)
	if e != nil {
		return e
	}
	defer db.Close()
	switch args[0] {
	case "oast":
		return oastCommand(ctx, args[1:], paths, out, errOut)
	case "templates":
		return templatesCommand(ctx, args[1:], paths, out, errOut)
	case "plugins":
		return pluginsCommand(ctx, args[1:], paths, out, errOut)
	case "wordlists":
		return wordlistsCommand(ctx, args[1:], paths, out, errOut)
	case "scan":
		return scanCommand(ctx, args[1:], paths, db, out, errOut)
	case "benchmark":
		return benchmarkCommand(ctx, args[1:], paths, out, errOut)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(errOut)
		var addrs values
		fs.Var(&addrs, "listen", "UI address (repeatable for the same workspace; default 127.0.0.1:6969)")
		cert := fs.String("tls-cert", "", "TLS certificate for remote UI")
		key := fs.String("tls-key", "", "TLS private key for remote UI")
		selfSigned := fs.Bool("self-signed", false, "create and reuse a user-local self-signed TLS certificate")
		tlsHost := fs.String("tls-host", "", "DNS name or public IP used to reach a self-signed UI")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected serve arguments")
		}
		if len(addrs) == 0 {
			addrs = values{"127.0.0.1:6969"}
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if *selfSigned {
			if *cert != "" || *key != "" {
				return fmt.Errorf("--self-signed cannot be combined with --tls-cert or --tls-key")
			}
			for _, addr := range addrs {
				bindHost, _, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return splitErr
				}
				bindIP := net.ParseIP(bindHost)
				if *tlsHost == "" && bindHost != "localhost" && (bindIP == nil || !bindIP.IsLoopback()) {
					return fmt.Errorf("--tls-host is required for a non-loopback self-signed UI")
				}
			}
			*cert, *key, e = webui.SelfSignedCertificate(paths.Root, *tlsHost)
			if e != nil {
				return e
			}
		} else if *tlsHost != "" {
			return fmt.Errorf("--tls-host requires --self-signed")
		}
		scheme := "http"
		if *cert != "" || *key != "" {
			if *cert == "" || *key == "" {
				return fmt.Errorf("both --tls-cert and --tls-key are required")
			}
			scheme = "https"
		}
		for _, addr := range addrs {
			fmt.Fprintf(out, "Anubis workspace: %s://%s\n", scheme, addr)
		}
		fmt.Fprintf(out, "Database: %s\n", paths.Database)
		if scheme == "https" {
			return webui.ServeAppTLS(ctx, addrs[0], *cert, *key, db, paths.Root, exe, addrs[1:]...)
		}
		return webui.ServeApp(ctx, addrs[0], db, paths.Root, exe, addrs[1:]...)
	case "init":
		fmt.Fprintf(out, "Anubis initialized\nData: %s\nDatabase: %s\n", paths.Root, paths.Database)
		fmt.Fprintf(out, "Shared plugins: %s\n", paths.Tools)
		return nil
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		fs.SetOutput(errOut)
		jsonOut := fs.Bool("json", false, "JSON output")
		provenanceOnly := fs.Bool("provenance-only", false, "verify installed manifests without running plugin processes")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("usage: anubis doctor [--json] [--provenance-only]")
		}
		var statuses []toolchain.Status
		if *provenanceOnly {
			statuses = toolchain.InspectProvenance(paths.Tools)
		} else {
			statuses = toolchain.Inspect(ctx, paths.Tools)
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(statuses)
		}
		fmt.Fprintf(out, "Data: %s\nShared plugins: %s\nSQLite: ready\n", paths.Root, paths.Tools)
		for _, s := range statuses {
			fmt.Fprintf(out, "%-12s %s\n", s.Name, s.State)
			if s.Version != "" {
				fmt.Fprintf(out, "  %s sha256:%s\n", s.Version, s.BinarySHA256)
			}
			if s.PackageSHA256 != "" {
				fmt.Fprintf(out, "  Package sha256:%s\n", s.PackageSHA256)
			}
			if s.TemplateState != "" {
				fmt.Fprintf(out, "  Templates %s", s.TemplateState)
				if s.TemplateSHA256 != "" {
					fmt.Fprintf(out, " sha256:%s", s.TemplateSHA256)
				}
				fmt.Fprintln(out)
			}
			if s.TemplateError != "" {
				fmt.Fprintln(errOut, s.TemplateError)
			}
			if s.Error != "" {
				fmt.Fprintln(errOut, s.Error)
			}
		}
		fmt.Fprintln(out, "Install/update: anubis plugins install all | Import: anubis plugins import --name TOOL --path BINARY")
		return nil
	case "scans":
		scans, e := db.ListScans(ctx)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(scans)
	}
	return nil
}

type values []string

func (v *values) String() string     { return strings.Join(*v, ",") }
func (v *values) Set(s string) error { *v = append(*v, s); return nil }

func scopeCommand(args []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "check" {
		return fmt.Errorf("usage: anubis scope check --include RULE [--exclude RULE] URL")
	}
	fs := flag.NewFlagSet("scope check", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var includes, excludes values
	fs.Var(&includes, "include", "include domain, wildcard or URL; repeatable")
	fs.Var(&excludes, "exclude", "exclude rule; repeatable")
	input := fs.String("targets-file", "", "include rules from file")
	oos := fs.String("oos-file", "", "exclusions from file")
	checkFile := fs.String("check-file", "", "candidate hosts or HTTP(S) URLs, one per line; no network requests")
	requireAll := fs.Bool("require-all", false, "return non-zero if any candidate URL is outside scope")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() == 0 && *checkFile == "" {
		return fmt.Errorf("provide URL arguments or --check-file")
	}
	if fs.NArg() > 0 && *checkFile != "" {
		return fmt.Errorf("use URL arguments or --check-file, not both")
	}
	for _, spec := range []struct {
		path string
		dest *values
	}{{*input, &includes}, {*oos, &excludes}} {
		if spec.path != "" {
			lines, e := readLines(spec.path)
			if e != nil {
				return e
			}
			*spec.dest = append(*spec.dest, lines...)
		}
	}
	p, e := scope.New(includes, excludes)
	if e != nil {
		return e
	}
	candidates := append([]string(nil), fs.Args()...)
	if *checkFile != "" {
		candidates, e = readLines(*checkFile)
		if e != nil {
			return fmt.Errorf("read candidate URL file: %w", e)
		}
		if len(candidates) == 0 {
			return fmt.Errorf("candidate URL file has no URLs")
		}
	}
	type decision struct {
		URL     string `json:"url"`
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	}
	denied := 0
	for _, u := range candidates {
		ok, reason := p.AllowsCandidate(u)
		if !ok {
			denied++
		}
		if e = json.NewEncoder(out).Encode(decision{u, ok, reason}); e != nil {
			return e
		}
	}
	if *requireAll && denied > 0 {
		return fmt.Errorf("scope preflight failed: %d of %d candidate URLs are outside scope or excluded", denied, len(candidates))
	}
	return nil
}

func readLines(path string) ([]string, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	lines := []string{}
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, s.Err()
}

const usage = `Anubis — local security assessment engine

Usage: anubis [--home PATH] COMMAND

Commands:
  init          Create private directories and migrate SQLite
  doctor        Inspect the managed plugins (--json for structured output)
  plugins       Install, update, import, inspect or roll back optional plugins
  templates     Update, import or inspect Nuclei template snapshots
  wordlists     List, install/update or verify pinned curated payload lists
  oast serve    Run a bounded loopback callback collector (collection only)
  oast correlate Map received callbacks to injected tokens (verdict only)
  oast listen   Collect callbacks from an explicit Interactsh provider
  scope check   Evaluate URL scope without making network requests
  inventory     Inspect subdomains, DNS records, HTTP status or site links
  scans list    List stored scans as JSON
  scan          Run the built-in scoped web profile (flags before targets)
  benchmark     Run the labelled in-memory engine benchmark
  auth set      Configure remote UI credentials from stdin
  serve         Open loopback UI or HTTPS UI (--self-signed --tls-host HOST)
  version       Print version

Example:
  anubis scope check --include '*.example.com' --exclude admin.example.com https://api.example.com
  anubis scope check --targets-file scope.txt --check-file candidates.txt --require-all

Use scan --help for request budgets and concurrency settings.`
