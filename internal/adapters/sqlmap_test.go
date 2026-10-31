package adapters

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"anubis/internal/scope"
	"anubis/internal/toolchain"
)

func TestSQLMapEvidenceAndPayloadURL(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "fixture")
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1.0; exit 0; fi\nprintf '%s\\n' 'Parameter: id (GET)' ' Type: boolean-based blind' ' Payload: id=1 AND 1=1'\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	manager := toolchain.Manager{Dir: filepath.Join(dir, "tools")}
	if _, err := manager.Import(context.Background(), "sqlmap", binary); err != nil {
		t.Fatal(err)
	}
	policy, _ := scope.New([]string{"http://lab.example"}, nil)
	o := NetworkOptions{Manager: manager, Policy: policy, Scratch: dir}
	f, err := o.SQLMap(context.Background(), "http://lab.example/?id=1", "id")
	if err != nil || len(f) != 1 || f[0].Status != "potential" || !strings.Contains(f[0].URL, "AND") {
		t.Fatal(f, err)
	}
	if _, err = o.SQLMap(context.Background(), "http://outside.example/?id=1", "id"); err == nil {
		t.Fatal("scope escape")
	}
}
