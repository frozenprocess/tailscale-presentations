package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"text/template"
)

//go:embed templates/*.json
var templateFS embed.FS

var objectTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		return string(b), err
	},
}).ParseFS(templateFS, "templates/*.json"))

// Label keys on every object a session creates.
const (
	labelPartOf  = "app.kubernetes.io/part-of"
	labelSession = "cage/session"
	labelRole    = "cage/role"
	labelMode    = "cage/mode"

	partOf = "agentcage"
)

// Annotation keys on agent pods.
const (
	annotationSecret    = "cage/secret"
	annotationStartedBy = "cage/started-by"
	annotationExpect    = "cage/expect"
)

// envVar is a container environment variable.
type envVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// podParams are the values the pod templates use.
type podParams struct {
	ID              string
	Mode            string
	Image           string
	TailscaleImage  string
	EgressProxy     string
	AgentRuntime    string
	BrokerRuntime   string
	NaiveRuntime    string
	SinkIP          string
	DeadlineSeconds int
	AgentEnv        []envVar
	Annotations     map[string]string
}

// Labels returns the labels of the session's object with the given role.
func (p podParams) Labels(role string) map[string]string {
	return map[string]string{
		labelPartOf:  partOf,
		labelSession: p.ID,
		labelRole:    role,
		labelMode:    p.Mode,
	}
}

// secretParams are the values the secret template uses.
type secretParams struct {
	Name    string
	Labels  map[string]string
	AuthKey string
}

// render executes the named template and checks that the result is
// valid JSON, so a template mistake fails here and not in the API
// server.
func render(name string, data any) ([]byte, error) {
	var buf bytes.Buffer
	if err := objectTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		return nil, err
	}
	if !json.Valid(buf.Bytes()) {
		return nil, fmt.Errorf("template %s produced invalid JSON", name)
	}
	return buf.Bytes(), nil
}
