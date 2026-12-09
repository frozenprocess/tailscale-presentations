package main

import (
	"fmt"
	"html/template"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// publicURL returns the URL of the view's Funnel page, or "" if there is
// no view or the tailnet's DNS name is unknown.
func publicURL(viewHost, tailnet string) string {
	if viewHost == "" || tailnet == "" {
		return ""
	}
	return "https://" + viewHost + "." + tailnet + "/"
}

// qrSVG returns an inline SVG QR code for url, drawn as one path so the
// page needs no image, script or request to show it. It is dark on a
// white tile in either color scheme, as scanners expect.
func qrSVG(url string) (template.HTML, error) {
	q, err := qrcode.New(url, qrcode.Medium)
	if err != nil {
		return "", err
	}
	bits := q.Bitmap() // includes the quiet zone
	var d strings.Builder
	for y, row := range bits {
		for x, dark := range row {
			if dark {
				fmt.Fprintf(&d, "M%d %dh1v1h-1z", x, y)
			}
		}
	}
	n := len(bits)
	return template.HTML(fmt.Sprintf(
		`<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code for %s"><rect width="%d" height="%d" fill="#fff"/><path d="%s" fill="#000"/></svg>`,
		n, n, template.HTMLEscapeString(url), n, n, d.String())), nil
}
