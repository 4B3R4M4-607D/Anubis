package adapters

import (
	"reflect"
	"testing"
)

func TestSemgrepArgumentsUseBoundedPerRuleTimeout(t *testing.T) {
	want := []string{"scan", "--oss-only", "--config", "rules.yaml", "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "10", "src"}
	if got := semgrepArguments("rules.yaml", "src"); !reflect.DeepEqual(got, want) {
		t.Fatalf("semgrepArguments() = %#v, want %#v", got, want)
	}
}
