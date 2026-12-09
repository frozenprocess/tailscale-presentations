// The cagectl command is the demo runner's interface to the Tailscale API
// and to the verdict checker.
//
// Usage:
//
//	cagectl up -name NAME -policy FILE   create a throwaway tailnet
//	cagectl policy -file FILE            replace its policy
//	cagectl key -tags tag:a[,tag:b]      mint a pre-approved auth key
//	cagectl addr -hostname NAME          print a device's IPv4 address
//	cagectl delete-device -hostname NAME remove a device
//	cagectl creds                        print the tailnet's OAuth client
//	cagectl proxy [-listen ADDR]         forward a local port to the control page
//	cagectl down                         delete the tailnet
//	cagectl verdict -mode MODE ...       check a run's claims
//
// up reads the organization's OAuth client from
// TAILSCALE_ORG_OAUTH_CLIENT_ID and TAILSCALE_ORG_OAUTH_CLIENT_SECRET and
// writes the new tailnet's credentials to a state file (mode 0600),
// which the other tailnet commands read.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// command is one cagectl subcommand.
type command struct {
	run   func(ctx context.Context, args []string) error
	usage string
}

var commands = map[string]command{
	"up":            {cmdUp, "create a throwaway tailnet and set its policy"},
	"down":          {cmdDown, "delete the tailnet"},
	"policy":        {cmdPolicy, "replace the tailnet's policy"},
	"key":           {cmdKey, "mint a pre-approved auth key"},
	"addr":          {cmdAddr, "print a device's IPv4 address, waiting for it to appear"},
	"delete-device": {cmdDeleteDevice, "remove a device from the tailnet"},
	"creds":         {cmdCreds, "print the tailnet's OAuth client as KEY=value lines"},
	"proxy":         {cmdProxy, "join the tailnet and forward a local port to the control page"},
	"verdict":       {cmdVerdict, "check a run's claims against its evidence"},
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, ok := commands[os.Args[1]]
	if !ok {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := cmd.run(ctx, os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "cagectl %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: cagectl <command> [flags]")
	for name, c := range commands {
		fmt.Fprintf(os.Stderr, "  %-14s %s\n", name, c.usage)
	}
	os.Exit(2)
}
