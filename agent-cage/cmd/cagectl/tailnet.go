package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"agentcage/internal/tsapi"
)

// Environment variables holding the organization's OAuth client.
const (
	envOrgClientID     = "TAILSCALE_ORG_OAUTH_CLIENT_ID"
	envOrgClientSecret = "TAILSCALE_ORG_OAUTH_CLIENT_SECRET"
)

// addrPollInterval is how often addr checks for a device to appear.
const addrPollInterval = 2 * time.Second

func cmdUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	name := fs.String("name", "agentcage", "display name of the new tailnet")
	policyPath := fs.String("policy", "policies/base.json", "policy file to apply")
	statePath := stateFlag(fs)
	fs.Parse(args)

	if _, err := os.Stat(*statePath); err == nil {
		return fmt.Errorf("%s exists; run cagectl down first", *statePath)
	}
	policy, err := readPolicy(*policyPath)
	if err != nil {
		return err
	}
	org := &tsapi.Client{ClientID: os.Getenv(envOrgClientID), ClientSecret: os.Getenv(envOrgClientSecret)}
	if org.ClientID == "" || org.ClientSecret == "" {
		return fmt.Errorf("set %s and %s", envOrgClientID, envOrgClientSecret)
	}
	tn, err := org.CreateTailnet(ctx, *name)
	if err != nil {
		return err
	}
	st := &state{TailnetID: tn.ID, DNSName: tn.DNSName, ClientID: tn.OAuthClient.ID, ClientSecret: tn.OAuthClient.Secret}
	if err := st.save(*statePath); err != nil {
		return fmt.Errorf("tailnet %s created but not recorded (delete it in the admin console): %w", tn.ID, err)
	}
	fmt.Printf("created tailnet %s (%s)\n", tn.DNSName, tn.ID)
	c := st.client()
	if err := c.SetPolicy(ctx, policy); err != nil {
		return err
	}
	// The operator's Ingress proxies serve HTTPS with certificates for
	// the tailnet's names; a new tailnet has those turned off.
	return c.EnableHTTPS(ctx)
}

func cmdDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	c, st, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	if err := c.DeleteTailnet(ctx, st.TailnetID); err != nil {
		return err
	}
	fmt.Printf("deleted tailnet %s\n", st.DNSName)
	return os.Remove(fs.Lookup("state").Value.String())
}

func cmdPolicy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("policy", flag.ExitOnError)
	path := fs.String("file", "", "policy file to apply (required)")
	c, _, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	policy, err := readPolicy(*path)
	if err != nil {
		return err
	}
	return c.SetPolicy(ctx, policy)
}

func cmdKey(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	tags := fs.String("tags", "", "comma-separated tags for the key (required)")
	reusable := fs.Bool("reusable", false, "allow the key to be used more than once")
	ephemeral := fs.Bool("ephemeral", true, "register devices as ephemeral")
	expiry := fs.Duration("expiry", 10*time.Minute, "key lifetime")
	c, _, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	if *tags == "" {
		return errors.New("-tags is required")
	}
	key, err := c.CreateAuthKey(ctx, tsapi.KeyOptions{
		Tags:      strings.Split(*tags, ","),
		Reusable:  *reusable,
		Ephemeral: *ephemeral,
		Expiry:    *expiry,
	})
	if err != nil {
		return err
	}
	fmt.Println(key)
	return nil
}

func cmdAddr(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("addr", flag.ExitOnError)
	hostname := fs.String("hostname", "", "device hostname (required)")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the device to appear")
	c, _, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	for {
		d, err := findDevice(ctx, c, *hostname)
		if err == nil {
			if ip, ok := d.IPv4(); ok {
				fmt.Println(ip)
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("device %q did not appear: %w", *hostname, ctx.Err())
		case <-time.After(addrPollInterval):
		}
	}
}

func cmdDeleteDevice(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("delete-device", flag.ExitOnError)
	hostname := fs.String("hostname", "", "device hostname (required)")
	c, _, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	d, err := findDevice(ctx, c, *hostname)
	if err != nil {
		return err
	}
	return c.DeleteDevice(ctx, d.NodeID)
}

func cmdCreds(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("creds", flag.ExitOnError)
	_, st, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}
	fmt.Printf("CLIENT_ID=%s\nCLIENT_SECRET=%s\nTAILNET_ID=%s\nTAILNET=%s\n", st.ClientID, st.ClientSecret, st.TailnetID, st.DNSName)
	return nil
}

// findDevice returns the newest device whose hostname is hostname.
func findDevice(ctx context.Context, c *tsapi.Client, hostname string) (*tsapi.Device, error) {
	devices, err := c.Devices(ctx)
	if err != nil {
		return nil, err
	}
	if d, ok := tsapi.Newest(devices, hostname); ok {
		return d, nil
	}
	return nil, fmt.Errorf("no device with hostname %q", hostname)
}

// readPolicy reads a policy file and checks that it is JSON. HuJSON
// comments are not supported.
func readPolicy(path string) (json.RawMessage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	return b, nil
}
