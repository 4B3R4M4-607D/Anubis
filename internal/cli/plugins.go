package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"anubis/internal/config"
	"anubis/internal/redact"
	"anubis/internal/toolchain"
	"anubis/internal/wordlists"
)

func pluginsCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: anubis plugins status|install|update|import|rollback")
	}
	m := toolchain.Manager{Dir: paths.Tools}
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return fmt.Errorf("unexpected plugins status arguments")
		}
		type pluginStatus struct {
			Name    string `json:"name"`
			Status  string `json:"status"`
			Path    string `json:"path"`
			Version string `json:"version"`
		}
		statuses := make([]pluginStatus, 0, len(toolchain.Registry))
		for _, item := range toolchain.Inspect(ctx, paths.Tools) {
			state := item.State
			if state == "detected" {
				state = "ok"
			}
			statuses = append(statuses, pluginStatus{item.Name, state, item.Path, pluginVersion(item.VersionOutput)})
		}
		return json.NewEncoder(out).Encode(statuses)
	case "install", "update":
		if len(args) < 2 {
			return fmt.Errorf("specify plugin names or all")
		}
		names := args[1:]
		if len(names) == 1 && names[0] == "all" {
			names = nil
			for _, t := range toolchain.Registry {
				names = append(names, t.Name)
			}
		}
		failures := 0
		for _, name := range names {
			lock, e := m.Install(ctx, name)
			if e != nil {
				failures++
				fmt.Fprintf(errOut, "[toolchain] %s: %s\n", name, redact.Text(e.Error()))
				continue
			}
			fmt.Fprintf(out, "[toolchain] %s %s ready\n", lock.Name, lock.Version)
		}
		if failures > 0 {
			return fmt.Errorf("%d plugin installations/updates failed; previous versions retained", failures)
		}
		return nil
	case "import":
		fs := flag.NewFlagSet("plugins import", flag.ContinueOnError)
		fs.SetOutput(errOut)
		name := fs.String("name", "", "approved plugin name")
		source := fs.String("path", "", "existing executable")
		if e := fs.Parse(args[1:]); e != nil {
			return e
		}
		if *name == "" || *source == "" || fs.NArg() != 0 {
			return fmt.Errorf("usage: plugins import --name TOOL --path BINARY")
		}
		lock, e := m.Import(ctx, *name, *source)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(lock)
	case "rollback":
		if len(args) != 2 {
			return fmt.Errorf("usage: plugins rollback TOOL")
		}
		return m.Rollback(args[1])
	default:
		return fmt.Errorf("unknown plugins command")
	}
}

var pluginVersionPattern = regexp.MustCompile(`(?i)(?:current\s+)?version\s*:?\s*v?(\d+(?:\.\d+)+(?:[#\w.-]*)?)|\bv?(\d+(?:\.\d+)+)(?:[#\w.-]*)?\b`)
var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func pluginVersion(output string) string {
	clean := ansiPattern.ReplaceAllString(output, "")
	for _, line := range strings.Split(clean, "\n") {
		if match := pluginVersionPattern.FindStringSubmatch(line); match != nil {
			if match[1] != "" {
				return match[1]
			}
			return match[2]
		}
	}
	return "unknown"
}

func wordlistsCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: wordlists list|install|update|verify [ID|all]")
	}
	m := wordlists.Manager{Dir: paths.Wordlists}
	ids := args[1:]
	switch args[0] {
	case "list":
		if len(ids) != 0 {
			return fmt.Errorf("usage: wordlists list")
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(m.List())
	case "install", "update":
		if len(ids) == 0 {
			return fmt.Errorf("specify a curated wordlist ID or all")
		}
	case "verify":
		if len(ids) == 0 {
			return fmt.Errorf("specify a curated wordlist ID or all")
		}
	default:
		return fmt.Errorf("unknown wordlists command %q", args[0])
	}
	if len(ids) == 1 && ids[0] == "all" {
		ids = make([]string, 0, len(wordlists.Manifest))
		for _, entry := range wordlists.Manifest {
			ids = append(ids, entry.ID)
		}
	}
	var failures int
	for _, id := range ids {
		var err error
		if args[0] == "verify" {
			err = m.Verify(id)
		} else {
			err = m.Install(ctx, id)
		}
		if err != nil {
			failures++
			fmt.Fprintf(errOut, "[wordlists] %s: %s\n", id, redact.Text(err.Error()))
			continue
		}
		if args[0] == "verify" {
			fmt.Fprintf(out, "[wordlists] %s verified\n", id)
		} else {
			fmt.Fprintf(out, "[wordlists] %s installed and hash-verified\n", id)
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d wordlist operations failed", failures)
	}
	return nil
}

func templatesCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: templates status|update|import --path DIR")
	}
	m := toolchain.Manager{Dir: paths.Tools}
	var lock toolchain.TemplateLock
	var err error
	switch args[0] {
	case "status":
		lock, _, err = m.TemplateSnapshot()
	case "update":
		lock, err = m.UpdateTemplates(ctx)
	case "import":
		fs := flag.NewFlagSet("templates import", flag.ContinueOnError)
		fs.SetOutput(errOut)
		path := fs.String("path", "", "directory with trusted YAML templates")
		if err = fs.Parse(args[1:]); err != nil {
			return err
		}
		if *path == "" || fs.NArg() != 0 {
			return fmt.Errorf("usage: templates import --path DIR")
		}
		lock, err = m.ImportTemplates(*path)
	default:
		return fmt.Errorf("unknown templates command")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(lock)
}
