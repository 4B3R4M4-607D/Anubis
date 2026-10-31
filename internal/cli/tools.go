package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"anubis/internal/config"
	"anubis/internal/redact"
	"anubis/internal/toolchain"
	"anubis/internal/wordlists"
)

func toolsCommand(ctx context.Context, args []string, paths config.Paths, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: anubis tools status|install|update|import|rollback")
	}
	m := toolchain.Manager{Dir: paths.Tools}
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return fmt.Errorf("unexpected tools status arguments")
		}
		return json.NewEncoder(out).Encode(toolchain.Inspect(ctx, paths.Tools))
	case "install", "update":
		if len(args) < 2 {
			return fmt.Errorf("specify tool names or all")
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
			return fmt.Errorf("%d tool installations/updates failed; previous versions retained", failures)
		}
		return nil
	case "import":
		fs := flag.NewFlagSet("tools import", flag.ContinueOnError)
		fs.SetOutput(errOut)
		name := fs.String("name", "", "approved tool name")
		source := fs.String("path", "", "existing executable")
		if e := fs.Parse(args[1:]); e != nil {
			return e
		}
		if *name == "" || *source == "" || fs.NArg() != 0 {
			return fmt.Errorf("usage: tools import --name TOOL --path BINARY")
		}
		lock, e := m.Import(ctx, *name, *source)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(lock)
	case "rollback":
		if len(args) != 2 {
			return fmt.Errorf("usage: tools rollback TOOL")
		}
		return m.Rollback(args[1])
	default:
		return fmt.Errorf("unknown tools command")
	}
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
