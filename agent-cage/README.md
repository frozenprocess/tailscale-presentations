# agentcage

A reproducible demo of per-session sandboxes for AI agents, built on
Tailscale identity, gVisor and Kubernetes. It shows, with evidence rather
than assertion, the difference between a sandbox that looks contained and
one that is not.

## Requirements

- Docker, Make, zstd, kubectl, Go 1.27, `jq`
- A Tailscale [**organization OAuth client allowed to create tailnets**](https://console.tailscale.com/admin/settings/trust-credentials), in
  `TAILSCALE_ORG_OAUTH_CLIENT_ID` and `TAILSCALE_ORG_OAUTH_CLIENT_SECRET`.
  Each run creates a throwaway tailnet and deletes it at the end; its
  credentials are kept in `.cage/state.json` (mode 0600) meanwhile. More info [here](https://github.com/tailscale-dev/summer-with-tailscale/tree/main/01-tailnet-sandboxes).
- For the cluster path: `kind` and `kubectl`. For gVisor: `zstd` on the host.

## Quick start: one Docker host (reviewers)

```sh
./demo.sh up               # tailnet, keys, services
./demo.sh act naive        # Act 1: expect the leak
./demo.sh act contained    # Act 3: expect containment
./demo.sh act revoked      # Act 4: tool grant removed mid-session
./demo.sh act split        # Act 5: data or internet, never both
./demo.sh down             # stop everything, delete the tailnet
```

The contained agent runs with `network_mode: none`, so it has only a
loopback interface under any runtime. Set `CAGE_RUNTIME=runsc` (with gVisor
installed for Docker) to also put it under gVisor.

## Cluster: kind

```sh
CAGE_RUNSC=1 k8s/demo-k8s.sh up    # omit CAGE_RUNSC for the runc fallback
k8s/demo-k8s.sh act naive
k8s/demo-k8s.sh act contained
k8s/demo-k8s.sh act revoked
k8s/demo-k8s.sh act split
k8s/demo-k8s.sh down
```

The control page answers only on the tailnet, and attributes every start
and kill to the caller tsnet's WhoIs reports; no request header can claim
an identity. The script reaches it through `bin/cagectl proxy`, an
ephemeral tailnet node tagged `tag:demo`, so its actions show as
`demo-runner (tag:demo)`. Run `bin/cagectl proxy` yourself to use the page
from a browser at `http://127.0.0.1:18081/`.

The read-only page at `https://agentcage-view.<tailnet>/` is public
through Funnel. It is served by its own pod (`k8s/42-view.yaml`), not by
the controller. That pod runs under gVisor and holds no API credentials
or service account token. It can reach only the egress proxy, and it
serves a rendered snapshot that it pulls from the controller's tailnet
node on port 8081. The policy grants `tag:view` that port alone, and its
policy test denies `tag:view` the control page and every service.

`CAGE_RUNSC=1` installs gVisor inside the kind node. Without it, the runtime
classes map to runc: a contained agent then has `eth0` and is held back only
by network policy, there is no syscall isolation, and the verdict skips the
loopback-only claim. The script uses its own kubeconfig in `.cage/`.
