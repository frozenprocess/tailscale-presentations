package jsonl

import (
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	type rec struct {
		Step string `json:"step"`
	}
	in := "2026/11/17 log line\n{\"step\":\"a\"}\n[1,2]\n{broken\n\n{\"step\":\"b\"}\n"
	got, err := Decode[rec](strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Step != "a" || got[1].Step != "b" {
		t.Errorf("Decode = %+v", got)
	}
}
