// Package jsonl decodes JSON-lines streams that may be interleaved with
// other output, such as container logs that mix events with log lines.
package jsonl

import (
	"bufio"
	"encoding/json"
	"io"
)

// maxLine is the longest line Decode reads.
const maxLine = 1 << 20

// Decode returns every line of r that parses as a JSON object of type T,
// skipping lines that do not.
func Decode[T any](r io.Reader) ([]T, error) {
	var out []T
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var v T
		if json.Unmarshal(line, &v) == nil {
			out = append(out, v)
		}
	}
	return out, sc.Err()
}
