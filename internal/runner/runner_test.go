package runner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The test binary is its own subprocess fixture; production never uses a shell.
func TestHelper(t *testing.T) {
	if os.Getenv("ANUBIS_TEST_HELPER") != "1" {
		return
	}
	switch os.Getenv("ANUBIS_TEST_MODE") {
	case "echo":
		fmt.Print(os.Args[len(os.Args)-1])
		if os.Getenv("ANUBIS_PARENT_SECRET") != "" {
			os.Exit(8)
		}
	case "error":
		fmt.Fprint(os.Stderr, "invalid flag from fixture")
		os.Exit(2)
	case "large":
		fmt.Print(strings.Repeat("x", 10000))
	case "wait":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

func fixture(mode string) Request {
	return Request{Binary: os.Args[0], Args: []string{"-test.run=^TestHelper$", "--", "literal;$(touch nope)"}, Env: []string{"ANUBIS_TEST_HELPER=1", "ANUBIS_TEST_MODE=" + mode}, Timeout: 2 * time.Second}
}

func TestLiteralArgumentsAndEnvironment(t *testing.T) {
	t.Setenv("ANUBIS_PARENT_SECRET", "never inherit")
	r, e := Run(context.Background(), fixture("echo"))
	if e != nil {
		t.Fatal(e, r)
	}
	if r.Stdout != "literal;$(touch nope)" {
		t.Fatal(r)
	}
}

func TestToolFailure(t *testing.T) {
	r, e := Run(context.Background(), fixture("error"))
	if e == nil || r.ExitCode != 2 || !strings.Contains(r.Stderr, "invalid flag") || r.Category != "TOOL_ERROR" {
		t.Fatal(r, e)
	}
}

func TestOutputBound(t *testing.T) {
	req := fixture("large")
	req.OutputLimit = 32
	r, e := Run(context.Background(), req)
	if e != nil || len(r.Stdout) != 32 || !r.Truncated {
		t.Fatal(r, e)
	}
}

func TestTimeout(t *testing.T) {
	req := fixture("wait")
	req.Timeout = 50 * time.Millisecond
	r, e := Run(context.Background(), req)
	if e == nil || r.Category != "TIMEOUT" || r.Duration > 2*time.Second {
		t.Fatal(r, e)
	}
}

func TestNoTimeoutFollowsParentContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req := fixture("wait")
	req.Timeout = 20 * time.Millisecond
	req.NoTimeout = true
	r, err := Run(ctx, req)
	if err == nil || r.Category != "TIMEOUT" || r.Duration < 70*time.Millisecond {
		t.Fatalf("NoTimeout did not follow only the parent context: result=%+v err=%v", r, err)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := Run(ctx, fixture("wait"))
	if e == nil || r.Category != "CANCELLED" {
		t.Fatal(r, e)
	}
}
