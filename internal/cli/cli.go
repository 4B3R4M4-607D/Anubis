package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
	Version   = "0.2.0-dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

func Run(ctx context.Context, args []string, out, errOut io.Writer) error {
	global := flag.NewFlagSet("anubis", flag.ContinueOnError)
	global.SetOutput(errOut)
	home := global.String("home", "", "private data directory (or ANUBIS_HOME)")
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
			return json.NewEncoder(out).Encode(map[string]string{"version": Version, "commit": Commit, "build_date": BuildDate, "go": runtime.Version()})
		}
		if len(args) > 1 {
			return fmt.Errorf("usage: anubis version [--json]")
		}
		fmt.Fprintf(out, "anubis %s commit=%s built=%s go=%s\n", Version, Commit, BuildDate, runtime.Version())
		return nil
	case "help":
		fmt.Fprintln(out, usage)
		return nil
	case "scope":
		return scopeCommand(args[1:], out, errOut)
	}
	paths, e := config.Resolve(*home)
	if e != nil {
		return e
	}
	switch args[0] {
	case "init", "doctor", "scans", "scan", "serve", "lab", "tools", "templates", "oast", "wordlists":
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
	case "tools":
		return toolsCommand(ctx, args[1:], paths, out, errOut)
	case "wordlists":
		return wordlistsCommand(ctx, args[1:], paths, out, errOut)
	case "scan":
		return scanCommand(ctx, args[1:], paths, db, out, errOut)
	case "lab":
		return labCommand(ctx, args[1:], paths, db, out, errOut)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(errOut)
		addr := fs.String("listen", "127.0.0.1:6969", "loopback UI address")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected serve arguments")
		}
		fmt.Fprintf(out, "Anubis report reader: http://%s\n", *addr)
		return webui.Serve(ctx, *addr, db)
	case "init":
		fmt.Fprintf(out, "Anubis initialized\nData: %s\nDatabase: %s\n", paths.Root, paths.Database)
		return nil
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		fs.SetOutput(errOut)
		jsonOut := fs.Bool("json", false, "JSON output")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("usage: anubis doctor [--json]")
		}
		statuses := toolchain.Inspect(ctx, paths.Tools)
		if *jsonOut {
			return json.NewEncoder(out).Encode(statuses)
		}
		fmt.Fprintf(out, "Data: %s\nSQLite: ready\n", paths.Root)
		for _, s := range statuses {
			fmt.Fprintf(out, "%-12s %s\n", s.Name, s.State)
			if s.Error != "" {
				fmt.Fprintln(errOut, s.Error)
			}
		}
		fmt.Fprintln(out, "Install/update: anubis tools install all | Import: anubis tools import --name TOOL --path BINARY")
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
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("provide at least one URL to check after the flags")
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
	type decision struct {
		URL     string `json:"url"`
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	}
	for _, u := range fs.Args() {
		ok, reason := p.Allows(u)
		if e = json.NewEncoder(out).Encode(decision{u, ok, reason}); e != nil {
			return e
		}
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
  doctor        Inspect the managed toolchain (--json for structured output)
  tools         Install, update, import, inspect or roll back managed binaries
  templates     Update, import or inspect Nuclei template snapshots
  wordlists     List, install/update or verify pinned curated payload lists
  oast serve    Run a bounded loopback callback collector (collection only)
  oast correlate Map received callbacks to injected tokens (verdict only)
  oast listen   Collect callbacks from an explicit Interactsh provider
  scope check   Evaluate URL scope without making network requests
  scans list    List stored scans as JSON
  scan          Run the built-in scoped web profile (flags before targets)
  lab test      Test the synthetic lab without opening a socket (--patched)
  lab serve     Serve a loopback-only synthetic lab
  serve         Read local reports at http://127.0.0.1:6969
  version       Print version

Example:
  anubis scope check --include '*.example.com' --exclude admin.example.com https://api.example.com

Use scan --help for request budgets and concurrency settings.`
