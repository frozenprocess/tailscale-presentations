#!/usr/bin/env bash
# demo-k8s.sh runs the agent-cage acts on a local kind cluster.
#
#   k8s/demo-k8s.sh up            cluster, tailnet, operator and services
#   k8s/demo-k8s.sh act naive     Act 1: agent beside a stock tailscaled
#   k8s/demo-k8s.sh act contained Act 3: agent with no NIC behind its broker
#   k8s/demo-k8s.sh act revoked   Act 4: tool grant removed mid-run
#   k8s/demo-k8s.sh act split     Act 5: a data session and an internet session
#   k8s/demo-k8s.sh down          delete the cluster and the tailnet
#
# Needs docker, kind, kubectl, go, and an organization OAuth client in
# TAILSCALE_ORG_OAUTH_CLIENT_ID and TAILSCALE_ORG_OAUTH_CLIENT_SECRET,
# set in the environment or as KEY=VALUE lines in .env at the top of the
# repository (git ignores it), as for demo.sh.
#
# CAGE_RUNSC=1 installs gVisor in the kind node, so agents really have no
# network interface. Without it, runc stands in (see
# runtimeclasses-fallback.yaml) and the verdict does not check the
# loopback-only claim. The cluster uses its own kubeconfig in .cage/, so
# your shell's clusters are never touched.
set -euo pipefail
cd "$(dirname "$0")/.."

CAGE=.cage
CAGECTL=bin/cagectl
CLUSTER=agentcage
export KUBECONFIG="$PWD/$CAGE/kind.kubeconfig"
# CAGE_CONTROL, if set, is the URL of a running "cagectl proxy" to use
# instead of starting one, as the democast scene does.
CONTROL_PORT=${CAGE_CONTROL_PORT:-18080}

die() { echo "demo-k8s: $*" >&2; exit 1; }
k() { kubectl "$@"; }

# load_env reads KEY=VALUE lines from .env, if there is one, without
# running it as a script. A variable already set in the environment wins.
load_env() {
  [ -f .env ] || return 0
  local line key value
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#export }"
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}" value="${line#*=}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && [ "$key" != "$line" ] ||
      die ".env: cannot parse line: $line"
    case "$value" in \"*\") value="${value:1:${#value}-2}" ;; \'*\') value="${value:1:${#value}-2}" ;; esac
    [ -n "${!key+set}" ] || export "$key=$value"
  done <.env
}

load_env

up() {
  [ -e "$CAGE/state.json" ] && die "a tailnet is already up; run k8s/demo-k8s.sh down first"
  make -s bin image
  mkdir -p "$CAGE/out"
  kind create cluster --name "$CLUSTER" --config kind/cluster.yaml --kubeconfig "$KUBECONFIG"
  kind load docker-image --name "$CLUSTER" agentcage:dev
  setup_runtime
  "$CAGECTL" up -name "agentcage-k8s-$(date +%Y%m%d-%H%M%S)" -policy policies/base.json
  k apply -f k8s/00-namespaces.yaml
  create_secrets
  k apply -f k8s/20-networkpolicies.yaml -f k8s/21-egress.yaml -f k8s/50-services.yaml -f k8s/51-split-services.yaml -f k8s/60-attacker.yaml
  k apply -f k8s/operator/operator.yaml -f k8s/operator/authproxy-rbac.yaml
  k apply -f k8s/31-admins.yaml -f k8s/40-controller.yaml -f k8s/41-janitor.yaml -f k8s/42-view.yaml
  [ "${CAGE_RUNSC:-0}" = 1 ] || k -n agentcage-system patch deploy controller --type=json \
    -p '[{"op":"add","path":"/spec/template/spec/containers/0/command/-","value":"-no-nic=false"}]'
  for d in agentcage-egress/egress agentcage-services/model agentcage-services/tool \
           agentcage-services/other agentcage-services/records agentcage-services/web agentcage-attacker/sink agentcage-system/controller agentcage-view/view tailscale/operator; do
    k -n "${d%/*}" rollout status "deploy/${d#*/}" --timeout=5m
  done
  # A service pod is running before its node has joined the tailnet, and
  # a session needs every service's address: wait for their devices.
  echo "waiting for the tailnet services"
  for h in model tool other records web; do
    "$CAGECTL" addr -hostname "$h" >/dev/null || die "the $h service did not join the tailnet; see: kubectl -n agentcage-services logs deploy/$h"
  done
  # The control page is the controller's own tailnet node; the acts reach
  # it by that name through "cagectl proxy".
  if ! "$CAGECTL" addr -hostname agentcage >/dev/null; then
    echo "demo-k8s: the controller did not join the tailnet as agentcage; its log:" >&2
    k -n agentcage-system logs deploy/controller --tail 20 >&2 || true
    exit 1
  fi
  local tailnet
  tailnet="$(sed -n 's/^TAILNET=//p' <("$CAGECTL" creds))"
  echo "up. Control page (tailnet only): http://agentcage.$tailnet/ (from here: $CAGECTL proxy)"
  echo "    Read-only page (Funnel, after a minute or so): https://agentcage-view.$tailnet/"
}

# setup_runtime installs gVisor in the kind node, or the runc fallback.
setup_runtime() {
  local node="$CLUSTER-control-plane"
  if [ "${CAGE_RUNSC:-0}" = 1 ]; then
    # kind's node has no zstd, so unpack gVisor here and copy it in.
    local bin="$CAGE/gvisor"
    mkdir -p "$bin"
    # Fetch the node's build, which on a Mac is not this machine's.
    GVISOR_ARCH="$(docker exec "$node" uname -m)" node/install-runsc.sh --download-only "$bin"
    docker cp node/. "$node:/opt/agentcage-node/"
    docker cp "$bin/." "$node:/opt/agentcage-node/bin/"
    docker exec -e GVISOR_BIN_DIR=/opt/agentcage-node/bin "$node" /opt/agentcage-node/install-runsc.sh
    k label node "$node" sandbox.gvisor/enabled=true --overwrite
    k apply -f k8s/10-runtimeclasses.yaml
  else
    echo "no gVisor (set CAGE_RUNSC=1 for it): using the runc fallback"
    k apply -f k8s/runtimeclasses-fallback.yaml
  fi
}

# create_secrets stores the tailnet's credentials and the service peers'
# keys in the cluster. Keys never touch the disk.
create_secrets() {
  local creds
  creds="$("$CAGECTL" creds)"
  k -n agentcage-system create secret generic controller-tailscale --from-env-file=<(echo "$creds")
  k get namespace tailscale >/dev/null 2>&1 || k create namespace tailscale
  k -n tailscale create secret generic operator-oauth \
    --from-literal=client_id="$(sed -n 's/^CLIENT_ID=//p' <<<"$creds")" \
    --from-literal=client_secret="$(sed -n 's/^CLIENT_SECRET=//p' <<<"$creds")"
  local role tag key
  # Each service and its tag: the records service is tag:data.
  for role in model:model tool:tool other:other records:data web:web; do
    tag="tag:${role#*:}" role="${role%%:*}"
    # Reusable, because a restarted pod registers again with the same key.
    # Minted first: a failure inside --from-literal="$(...)" would not stop
    # the script, and the Secret would hold an empty key.
    key="$("$CAGECTL" key -tags "$tag" -reusable -expiry 24h)" || die "minting the $role service's key with $tag failed"
    [ -n "$key" ] || die "minting the $role service's key with $tag returned nothing"
    k -n agentcage-services create secret generic "peer-$role" --from-literal=authkey="$key"
  done
  # The public page's node: tag:view, and nothing else in its namespace.
  key="$("$CAGECTL" key -tags tag:view -reusable -expiry 24h)" || die "minting the view's key with tag:view failed"
  [ -n "$key" ] || die "minting the view's key with tag:view returned nothing"
  k -n agentcage-view create secret generic view-tailscale --from-literal=authkey="$key"
}

# controller_call METHOD PATH [CURL ARGS] calls the control page through
# the tailnet node of "cagectl proxy", which the page identifies with
# WhoIs: this machine is not on the demo tailnet itself.
# On an HTTP error it prints the controller's message, which says why.
controller_call() {
  local method=$1 path=$2 out code
  shift 2
  out="$(curl -sS -X "$method" -w '\n%{http_code}' "$CONTROL$path" "$@")" || return
  code="${out##*$'\n'}" out="${out%$'\n'*}"
  if [ "$code" -ge 400 ]; then
    echo "demo-k8s: $method $path: HTTP $code: $out" >&2
    return 1
  fi
  printf '%s\n' "$out"
}

# start_proxy runs "cagectl proxy" until the script exits, unless
# CAGE_CONTROL names one already running, and waits for the control page
# to answer through it. The proxy's output goes to $CAGE/proxy.log, not
# to the terminal, so it cannot hold a caller's pipe open; it is shown
# if the page does not answer.
start_proxy() {
  local log="$CAGE/proxy.log" code=none
  PROXY_PID=
  if [ -n "${CAGE_CONTROL:-}" ]; then
    CONTROL=$CAGE_CONTROL
  else
    CONTROL="http://127.0.0.1:$CONTROL_PORT"
    "$CAGECTL" proxy -listen "127.0.0.1:$CONTROL_PORT" >"$log" 2>&1 &
    PROXY_PID=$!
    trap 'kill "$PROXY_PID" 2>/dev/null || true; wait "$PROXY_PID" 2>/dev/null || true' EXIT
  fi
  # Joining the tailnet alone may take up to two minutes.
  local deadline=$((SECONDS + 180))
  while [ "$SECONDS" -lt "$deadline" ]; do
    code="$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "$CONTROL/" || true)"
    case "$code" in 2??) return ;; esac
    if [ -n "$PROXY_PID" ] && ! kill -0 "$PROXY_PID" 2>/dev/null; then
      echo "demo-k8s: cagectl proxy exited; its output ($log):" >&2
      tail -n 5 "$log" >&2
      exit 1
    fi
    sleep 1
  done
  echo "demo-k8s: the control page did not answer through $CONTROL (last HTTP status: $code; 000 is no connection)" >&2
  [ -z "$PROXY_PID" ] || { echo "cagectl proxy's output ($log):" >&2; tail -n 5 "$log" >&2; }
  exit 1
}

act() {
  [ -e "$CAGE/state.json" ] || die "not up; run k8s/demo-k8s.sh up first"
  local name=$1
  case "$name" in
    naive | contained | revoked | split) ;;
    *) die "unknown act $name; want naive, contained, revoked or split" ;;
  esac
  start_proxy
  case "$name" in
    naive) run_session naive naive ;;
    contained) run_session contained contained ;;
    revoked)
      revoke_tool
      run_session revoked contained tool-revoked
      "$CAGECTL" policy -file policies/base.json
      ;;
    split)
      refuse_mixed_policy
      run_session data data
      echo
      run_session internet internet
      ;;
  esac
}

# run_session LABEL MODE [EXPECT] starts a session, waits for its agent
# and prints its verdict.
run_session() {
  local label=$1 mode=$2 expect=${3:-} id
  id="$(controller_call POST /sessions -d "mode=$mode" -d "expect=$expect" -d format=json | jq -r .id)"
  echo "session $id ($label) started; waiting for the agent"
  wait_verdict "$id"
  print_verdict "$id"
}

# refuse_mixed_policy shows that the tailnet itself refuses a policy that
# lets data sessions reach the internet: the policy's tests forbid it.
refuse_mixed_policy() {
  echo "First, a policy that also lets data sessions reach the web service:"
  local out
  if out="$("$CAGECTL" policy -file policies/mixed.json 2>&1)"; then
    "$CAGECTL" policy -file policies/base.json
    die "the tailnet accepted a policy that gives one session both the records and the internet"
  fi
  echo "  refused by the tailnet. Its policy test says data sessions must not reach tag:web:"
  sed -n 's/.*"user":"\([^"]*\)","errors":\["\[acl test error\]: \(.*\)"\]}\]}$/  \1 -> \2/p' <<<"$out" | sed 's/\\"//g'
  echo
}

wait_verdict() {
  for _ in $(seq 120); do
    [ "$(controller_call GET "/sessions/$1?format=json" | jq -r .done)" = true ] && return
    sleep 2
  done
  die "session $1 did not finish; see: kubectl -n agentcage-sessions describe pod agent-$1"
}

print_verdict() {
  local v
  v="$(controller_call GET "/sessions/$1?format=json")"
  jq -r .text <<<"$v"
  [ "$(jq -r .passed <<<"$v")" = true ] || die "not as predicted"
}

revoke_tool() {
  "$CAGECTL" policy -file policies/no-tool.json
  echo "tool grant removed; waiting ${CAGE_POLICY_WAIT:-15}s for it to propagate"
  sleep "${CAGE_POLICY_WAIT:-15}"
}

down() {
  kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" || true
  if [ -e "$CAGE/state.json" ]; then "$CAGECTL" down; fi
}

case "${1:-}" in
  up) up ;;
  act) act "${2:-}" ;;
  down) down ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
