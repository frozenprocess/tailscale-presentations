package kube

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestClient(t *testing.T) {
	var gotAuth, gotQuery, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		switch {
		case r.URL.Path == "/api/v1/namespaces/s/pods/missing":
			http.NotFound(w, r)
		case r.URL.Path == "/api/v1/namespaces/s/pods/forbidden":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			io.WriteString(w, `{"items":[{"metadata":{"name":"p1"}}]}`)
		}
	}))
	defer srv.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenPath, []byte("tok\n"), 0o600)
	c := &Client{BaseURL: srv.URL, TokenPath: tokenPath}
	ctx := context.Background()

	var list struct {
		Items []struct {
			Metadata struct{ Name string } `json:"metadata"`
		} `json:"items"`
	}
	if err := c.List(ctx, "/api/v1/namespaces/s/pods", "app=x,cage/session in (a)", &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].Metadata.Name != "p1" {
		t.Errorf("list = %+v", list)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotQuery != "labelSelector=app%3Dx%2Ccage%2Fsession+in+%28a%29" {
		t.Errorf("query = %q", gotQuery)
	}

	if err := c.Create(ctx, "/api/v1/namespaces/s/pods", []byte(`{"kind":"Pod"}`)); err != nil || gotBody != `{"kind":"Pod"}` {
		t.Errorf("Create: err %v, body %q", err, gotBody)
	}
	if err := c.Delete(ctx, "/api/v1/namespaces/s/pods/missing"); err != nil {
		t.Errorf("Delete of a missing object = %v, want nil", err)
	}
	if err := c.Get(ctx, "/api/v1/namespaces/s/pods/missing", new(any)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get of a missing object = %v, want ErrNotFound", err)
	}
	var se *StatusError
	if err := c.Get(ctx, "/api/v1/namespaces/s/pods/forbidden", new(any)); !errors.As(err, &se) || se.Code != 403 {
		t.Errorf("Get forbidden = %v, want StatusError 403", err)
	}
}
