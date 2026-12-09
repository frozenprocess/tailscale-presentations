// The sockdir command prepares a session's socket directory before the
// broker starts.
//
// The kubelet creates a hostPath directory owned by root with mode 0755,
// so the non-root broker could not create its socket there, and every
// user on the node could list it. sockdir runs as an init container with
// only the CHOWN and FOWNER capabilities and hands the directory to the
// broker's user and the group the agent shares with it.
package main

import (
	"flag"
	"log"
	"os"
)

var (
	dir  = flag.String("dir", "/run/cage", "directory to prepare")
	uid  = flag.Int("uid", 10002, "owner: the broker's user ID")
	gid  = flag.Int("gid", 10000, "group: shared by the broker and the agent")
	mode = flag.Uint("mode", 0o750, "permission bits")
)

func main() {
	flag.Parse()
	if err := os.Chown(*dir, *uid, *gid); err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(*dir, os.FileMode(*mode)); err != nil {
		log.Fatal(err)
	}
}
