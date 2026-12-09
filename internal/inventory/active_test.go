package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBruteFiltersWildcardAnswers(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]string, error) {
		switch {
		case strings.HasPrefix(host, "anubis-"):
			return []string{"10.0.0.1"}, nil
		case host == "www.example.com":
			return []string{"10.0.0.2"}, nil
		case host == "api.example.com":
			return []string{"10.0.0.1"}, nil
		case host == "mail.example.com":
			return []string{"10.0.0.3", "10.0.0.1"}, nil
		default:
			return nil, errors.New("no such host")
		}
	}
	hosts, err := bruteWithLookup(context.Background(), "example.com", []string{"www", "api", "mail", "missing", "www"}, BruteOptions{Workers: 2}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := []Host{
		{Name: "mail.example.com", Sources: []string{BruteSource}},
		{Name: "www.example.com", Sources: []string{BruteSource}},
	}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("hosts=%+v", hosts)
	}
}

func TestBruteStopsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := bruteWithLookup(ctx, "example.com", []string{"www"}, BruteOptions{}, func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.1"}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestReadWordsSkipsCommentsAndInvalidLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "words.txt")
	body := "# comment\nWWW\napi\napi\n\nbad/ label\n../etc\nmail\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	words, err := readWords(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"www", "api", "mail"}; !reflect.DeepEqual(words, want) {
		t.Fatalf("words=%v", words)
	}
}

func TestBruteRejectsExplicitMissingWordlist(t *testing.T) {
	_, err := Brute(context.Background(), "example.com", BruteOptions{Wordlist: filepath.Join(t.TempDir(), "absent.txt")})
	if err == nil {
		t.Fatal("missing explicit wordlist accepted")
	}
}

func TestMergeUnionsSources(t *testing.T) {
	merged := Merge(
		[]Host{{Name: "api.example.com", Sources: []string{"crtsh"}}, {Name: "www.example.com", Sources: []string{"wayback"}}},
		[]Host{{Name: "api.example.com", Sources: []string{"dns-brute"}}, {Name: "www.example.com", Sources: []string{"wayback", "crtsh"}}},
	)
	want := []Host{
		{Name: "api.example.com", Sources: []string{"crtsh", "dns-brute"}},
		{Name: "www.example.com", Sources: []string{"crtsh", "wayback"}},
	}
	if !reflect.DeepEqual(merged, want) {
		t.Fatalf("merged=%+v", merged)
	}
}
