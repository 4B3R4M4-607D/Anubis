package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"anubis/internal/inventory"
	"anubis/internal/scan"
)

func inventoryCommand(ctx context.Context, args []string, out, errOut io.Writer) error {
	usage := "usage: anubis inventory subdomains|dns|http|links [flags] TARGET"
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}
	switch args[0] {
	case "-h", "--help":
		_, err := fmt.Fprintln(out, usage)
		return err
	case "dns", "http", "links":
		return assetInventoryCommand(ctx, args, out, errOut)
	case "subdomains":
	default:
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet("inventory subdomains", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var exclude values
	fs.Var(&exclude, "exclude", "hostname or host pattern to exclude (repeatable)")
	timeout := fs.Duration("timeout", 180*time.Second, "maximum time to query providers and resolve wordlist candidates")
	source := fs.String("source", "", "query one provider ("+inventory.SourceChoices+") instead of the configured defaults")
	brute := fs.Bool("brute", false, "resolve wordlist candidates with DNS in addition to passive sources")
	wordlist := fs.String("wordlist", "", "wordlist for --brute (default: "+inventory.DefaultBruteWordlist+")")
	workers := fs.Int("workers", 64, "concurrent DNS lookups for --brute (1..256)")
	bruteWords := fs.Int("brute-words", 0, "maximum wordlist labels resolved per domain for --brute (0 = all)")
	jsonOut := fs.Bool("json", false, "print hostnames and sources as a JSON array")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 || *timeout <= 0 || *workers < 1 || *workers > 256 || *bruteWords < 0 {
		return fmt.Errorf("provide one domain after the flags, a positive timeout, 1..256 workers and a non-negative brute-words limit")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	hosts, lookupErr := inventory.Subdomains(ctx, fs.Arg(0), exclude, *source)
	if *brute {
		bruteHosts, bruteErr := inventory.Brute(ctx, fs.Arg(0), inventory.BruteOptions{Wordlist: *wordlist, Workers: *workers, MaxWords: *bruteWords})
		hosts = inventory.Merge(hosts, bruteHosts)
		lookupErr = errors.Join(lookupErr, bruteErr)
	}
	if hosts == nil {
		return lookupErr
	}
	if *jsonOut {
		return errors.Join(json.NewEncoder(out).Encode(hosts), lookupErr)
	}
	for _, host := range hosts {
		if _, err := fmt.Fprintln(out, host.Name); err != nil {
			return errors.Join(err, lookupErr)
		}
	}
	return lookupErr
}

func assetInventoryCommand(ctx context.Context, args []string, out, errOut io.Writer) error {
	mode := args[0]
	fs := flag.NewFlagSet("inventory "+mode, flag.ContinueOnError)
	fs.SetOutput(errOut)
	timeout := fs.Duration("timeout", 30*time.Second, "maximum run duration")
	var (
		recordType string
		opts       scan.WebInventoryOptions
		exclude    values
	)
	if mode == "dns" {
		fs.StringVar(&recordType, "type", "IP", "record type (IP, A, AAAA, CNAME, TXT, MX, NS, CAA)")
	} else {
		fs.BoolVar(&opts.AllowPrivate, "allow-private", false, "allow explicitly selected private or loopback origin")
		fs.Var(&exclude, "exclude", "URL or host scope exclusion (repeatable)")
		if mode == "links" {
			fs.IntVar(&opts.MaxPages, "max-pages", 10, "maximum number of pages to fetch (1..100000)")
		} else {
			fs.BoolVar(&opts.Title, "title", false, "use one GET request to include the HTML page title")
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 || *timeout <= 0 {
		return fmt.Errorf("provide one explicit target after the flags and a positive timeout")
	}
	if mode == "links" && opts.MaxPages <= 0 {
		return fmt.Errorf("--max-pages must be between 1 and 100000")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	encoder := json.NewEncoder(out)
	if mode == "dns" {
		result, err := inventory.DNS(ctx, fs.Arg(0), recordType)
		if err != nil {
			return err
		}
		return encoder.Encode(result)
	}
	opts.Exclude = exclude
	pages, lookupErr := scan.InspectWeb(ctx, fs.Arg(0), opts)
	if pages == nil {
		return lookupErr
	}
	return errors.Join(encoder.Encode(pages), lookupErr)
}
