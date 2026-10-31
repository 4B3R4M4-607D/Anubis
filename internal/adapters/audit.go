package adapters

import (
	"encoding/json"
	"os"
	"strings"

	"anubis/internal/redact"
	"anubis/internal/runner"
)

func audit(dir, name, version, binary string, args []string, r runner.Result, scrub ...func(string) string) error {
	cleanText := redact.Text
	if len(scrub) > 0 && scrub[0] != nil {
		cleanText = scrub[0]
	}
	clean := make([]string, len(args))
	for i, arg := range args {
		if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
			clean[i] = cleanText(redact.URL(arg))
		} else {
			clean[i] = cleanText(arg)
		}
	}
	r.Stdout = cleanText(r.Stdout)
	r.Stderr = cleanText(r.Stderr)
	f, e := os.CreateTemp(dir, name+"-execution-*.json")
	if e != nil {
		return e
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(struct {
		Tool, Version, Binary string
		Args                  []string
		Result                runner.Result
	}{name, version, binary, clean, r})
}
