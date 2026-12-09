package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStale(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{"live1", "dead1", "fresh1"} {
		os.Mkdir(filepath.Join(dir, name), 0o750)
	}
	os.Chtimes(filepath.Join(dir, "live1"), old, old)
	os.Chtimes(filepath.Join(dir, "dead1"), old, old)
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	os.Chtimes(filepath.Join(dir, "file"), old, old)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	live := map[string]bool{"live1": true}
	var got []string
	for _, e := range entries {
		if stale(e, live, time.Now()) {
			got = append(got, e.Name())
		}
	}
	if len(got) != 1 || got[0] != "dead1" {
		t.Errorf("stale = %v, want [dead1]", got)
	}
}
