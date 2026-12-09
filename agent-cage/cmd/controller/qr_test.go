package main

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

func TestPublicURL(t *testing.T) {
	if got := publicURL("agentcage-view", "tail1234.ts.net"); got != "https://agentcage-view.tail1234.ts.net/" {
		t.Errorf("publicURL = %q", got)
	}
	if publicURL("", "tail1234.ts.net") != "" || publicURL("agentcage-view", "") != "" {
		t.Error("publicURL without a view or a tailnet is not empty")
	}
}

func TestIndexShowsQR(t *testing.T) {
	kc := fakePods(t, map[string]string{"sessions": "", "naive": ""})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc, logf: t.Logf}
	url := publicURL("agentcage-view", "tail1234.ts.net")
	qr, err := qrSVG(url)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(qr), `<svg class="qr"`) || !strings.Contains(string(qr), `<path d="M`) {
		t.Fatalf("qrSVG = %.80s…", qr)
	}
	// The SVG draws each dark module of the code, at its place, and no
	// other.
	q, _ := qrcode.New(url, qrcode.Medium)
	bits := q.Bitmap()
	if !strings.Contains(string(qr), fmt.Sprintf(`viewBox="0 0 %d %d"`, len(bits), len(bits))) {
		t.Errorf("viewBox is not %d modules square", len(bits))
	}
	dark := 0
	for y, row := range bits {
		for x, on := range row {
			if on {
				dark++
				if !strings.Contains(string(qr), fmt.Sprintf("M%d %dh", x, y)) {
					t.Fatalf("module (%d,%d) not drawn", x, y)
				}
			}
		}
	}
	if n := strings.Count(string(qr), "M"); n != dark {
		t.Errorf("SVG draws %d modules, want %d", n, dark)
	}
	u := &ui{m: m, publicURL: url, publicQR: qr}
	rec := httptest.NewRecorder()
	u.viewMux().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "GET", "/", nil))
	body := rec.Body.String()
	if !strings.Contains(body, string(qr)) || !strings.Contains(body, `href="`+url+`"`) {
		t.Errorf("index has no QR code or link for %s:\n%s", url, body)
	}
}
