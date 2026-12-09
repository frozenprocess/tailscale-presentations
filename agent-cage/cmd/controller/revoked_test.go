package main

import (
	"os"
	"testing"
)

// TestGrantsInPolicyFiles checks the revocation check against the
// policies the acts actually apply.
func TestGrantsInPolicyFiles(t *testing.T) {
	tests := map[string]bool{
		"../../policies/base.json":    true,
		"../../policies/no-tool.json": false,
	}
	for file, want := range tests {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		got, err := grants(b, sessionTags[modeContained], toolTag)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got != want {
			t.Errorf("%s: grants(%s -> %s) = %v, want %v", file, sessionTags[modeContained], toolTag, got, want)
		}
	}
}

func TestGrantsWildcard(t *testing.T) {
	got, err := grants([]byte(`{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`), "tag:sbx", toolTag)
	if err != nil || !got {
		t.Errorf("wildcard grant: got %v, %v; want true", got, err)
	}
}
