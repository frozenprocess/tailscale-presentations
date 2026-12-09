package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"agentcage/internal/tsapi"
)

// defaultStatePath is where up records the tailnet it created.
const defaultStatePath = ".cage/state.json"

// state is what up records about the tailnet it created. It holds the
// tailnet's OAuth client secret, so it is written with mode 0600.
type state struct {
	TailnetID    string `json:"tailnetId"`
	DNSName      string `json:"dnsName"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

func stateFlag(fs *flag.FlagSet) *string {
	return fs.String("state", defaultStatePath, "state file written by up")
}

func loadState(path string) (*state, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no tailnet: %s does not exist; run cagectl up first", path)
	}
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

func (st *state) save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// client returns an API client for the recorded tailnet.
func (st *state) client() *tsapi.Client {
	return &tsapi.Client{
		ClientID:     st.ClientID,
		ClientSecret: st.ClientSecret,
		TailnetID:    st.TailnetID,
		Tailnet:      st.DNSName,
	}
}

// tailnetClient parses fs with args and returns a client for the tailnet
// in the state file named by the -state flag.
func tailnetClient(fs *flag.FlagSet, args []string) (*tsapi.Client, *state, error) {
	statePath := stateFlag(fs)
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	st, err := loadState(*statePath)
	if err != nil {
		return nil, nil, err
	}
	return st.client(), st, nil
}
