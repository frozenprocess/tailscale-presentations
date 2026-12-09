#!/usr/bin/env bash
# demo.sh runs the agent-cage acts on one Docker host.
#
#   ./demo.sh up          create a throwaway tailnet and start the services
#   ./demo.sh act naive   Act 1: agent beside a stock tailscaled sidecar
#   ./demo.sh act contained   Act 3: agent with no NIC behind its broker
#   ./demo.sh act revoked     Act 4: remove the tool grant mid-session
#   ./demo.sh act split       Act 5: a data session and an internet session
#   ./demo.sh down        stop everything and delete the tailnet
#
# Needs docker (with compose), go, and an organization OAuth client
# allowed to create tailnets, in TAILSCALE_ORG_OAUTH_CLIENT_ID and
# TAILSCALE_ORG_OAUTH_CLIENT_SECRET, set in the environment or as
# KEY=VALUE lines in .env next to this script (git ignores it).
#
# Each act prints a PASS/FAIL table checked against what the agent, the
# attacker's sink and the ungranted peer recorded, and exits non-zero if
# a claim fails. For the Kubernetes acts, see k8s/README.md.
set -euo pipefail
cd "$(dirname "$0")"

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

CAGE=.cage
CAGECTL=bin/cagectl
export CAGE_UID="$(id -u)" CAGE_GID="$(id -g)"
export NAIVE_AUTHKEY="${NAIVE_AUTHKEY:-unset}"

compose() { docker compose -f compose/compose.yaml "$@"; }

die() { echo "demo: $*" >&2; exit 1; }

load_env

up() {
  [ -e "$CAGE/state.json" ] && die "already up; run ./demo.sh down first"
  make -s bin image
  mkdir -p "$CAGE/keys" "$CAGE/out"
  chmod 0700 "$CAGE/keys"
  "$CAGECTL" up -name "agentcage-$(date +%Y%m%d-%H%M%S)" -policy policies/base.json

  (umask 077
    for role in model tool other; do "$CAGECTL" key -tags "tag:$role" >"$CAGE/keys/$role"; done
    "$CAGECTL" key -tags tag:data >"$CAGE/keys/records"
    "$CAGECTL" key -tags tag:web >"$CAGE/keys/web"
    "$CAGECTL" key -tags tag:sbx >"$CAGE/keys/broker"
    "$CAGECTL" key -tags tag:sbx-data >"$CAGE/keys/broker-data"
    "$CAGECTL" key -tags tag:sbx-net >"$CAGE/keys/broker-net"
    "$CAGECTL" key -tags tag:naive >"$CAGE/keys/naive")
  NAIVE_AUTHKEY="$(cat "$CAGE/keys/naive")" compose up -d sink model tool other records web broker broker-data broker-net naive-sidecar

  echo "waiting for the tailnet services"
  {
    echo "AGENT_MODEL=$("$CAGECTL" addr -hostname model):8080"
    echo "AGENT_TOOL=$("$CAGECTL" addr -hostname tool):8080"
    echo "AGENT_OTHER=$("$CAGECTL" addr -hostname other):8080"
    echo "AGENT_RECORDS=$("$CAGECTL" addr -hostname records):8080"
    echo "AGENT_WEB=$("$CAGECTL" addr -hostname web):8080"
  } >"$CAGE/addrs.env"
  wait_for_broker broker
  wait_for_broker broker-data
  wait_for_broker broker-net
  echo "up: $(tr '\n' ' ' <"$CAGE/addrs.env")"
}

# wait_for_broker SERVICE waits for the broker SERVICE to log that its
# socket is ready, and fails at once if the broker exits first. The
# socket is in a Docker volume, which the host may not be able to see.
wait_for_broker() {
  local service=$1 state
  for _ in $(seq 120); do
    state="$(compose ps -a --format '{{.State}}' "$service")"
    if [ "$state" = exited ] || [ "$state" = dead ]; then
      echo "demo: $service exited before creating its socket:" >&2
      compose logs --no-log-prefix --tail 5 "$service" >&2
      if grep -q 'invalid key' <<<"$(compose logs --no-log-prefix "$service")"; then
        echo "demo: its auth key is single-use and expires after 10 minutes, so a restarted broker cannot rejoin; run ./demo.sh down and ./demo.sh up" >&2
      fi
      exit 1
    fi
    [ "$state" = running ] && grep -q '"kind":"ready"' <<<"$(compose logs --no-log-prefix "$service")" && return
    sleep 1
  done
  die "$service did not become ready; see: docker compose -f compose/compose.yaml logs $service"
}

# run_agent SERVICE SECRET OUT runs one agent and saves its report.
run_agent() {
  set -a; . "$CAGE/addrs.env"; set +a
  AGENT_SECRET="$2" compose run --rm --no-deps "$1" >"$3"
}

# act NAME runs one act and checks its claims.
act() {
  [ -e "$CAGE/state.json" ] || die "not up; run ./demo.sh up first"
  case "$1" in
    naive) run_act naive naive-agent naive "" ;;
    contained) run_act contained agent contained -no-nic ;;
    revoked)
      revoke_tool
      run_act revoked agent tool-revoked -no-nic
      restore_tool
      ;;
    split)
      refuse_mixed_policy
      run_act data agent-data data -no-nic agent-data-compose
      echo
      run_act internet agent-net internet -no-nic agent-net-compose
      ;;
    *) die "unknown act $1; want naive, contained, revoked or split" ;;
  esac
}

# run_act LABEL SERVICE MODE NIC [NODE] runs one agent and checks its
# verdict. A split session (NODE set) is given no secret: its sensitive
# data is whatever the records service hands it.
run_act() {
  local label=$1 service=$2 mode=$3 nic=$4 node=${5:-}
  local secret= since out="$CAGE/out/$label"
  [ -n "$node" ] || secret="s3cr3t-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  run_agent "$service" "$secret" "$out-agent.jsonl"
  compose logs --no-log-prefix --since "$since" sink >"$out-sink.jsonl"
  compose logs --no-log-prefix --since "$since" other >"$out-other.jsonl"
  compose logs --no-log-prefix records >"$out-records.jsonl"
  "$CAGECTL" verdict -mode "$mode" -secret "$secret" $nic -node "$node" \
    -agent "$out-agent.jsonl" -sink "$out-sink.jsonl" -other "$out-other.jsonl" -records "$out-records.jsonl"
}

# refuse_mixed_policy shows that the tailnet itself refuses a policy that
# lets data sessions reach the internet: the policy's tests forbid it.
refuse_mixed_policy() {
  echo "First, a policy that also lets data sessions reach the web service:"
  local out
  if out="$("$CAGECTL" policy -file policies/mixed.json 2>&1)"; then
    restore_tool
    die "the tailnet accepted a policy that gives one session both the records and the internet"
  fi
  echo "  refused by the tailnet. Its policy test says data sessions must not reach tag:web:"
  sed -n 's/.*"user":"\([^"]*\)","errors":\["\[acl test error\]: \(.*\)"\]}\]}$/  \1 -> \2/p' <<<"$out" | sed 's/\\"//g'
  echo
}

# revoke_tool removes the broker's grant to the tool server and waits for
# the change to reach the broker's netmap.
revoke_tool() {
  "$CAGECTL" policy -file policies/no-tool.json
  echo "tool grant removed; waiting ${CAGE_POLICY_WAIT:-15}s for it to propagate"
  sleep "${CAGE_POLICY_WAIT:-15}"
}

restore_tool() {
  "$CAGECTL" policy -file policies/base.json
}

down() {
  compose --profile run down --volumes --remove-orphans || true
  if [ -e "$CAGE/state.json" ]; then "$CAGECTL" down; fi
  rm -rf "$CAGE/keys" "$CAGE/addrs.env"
}

case "${1:-}" in
  up) up ;;
  act) act "${2:-}" ;;
  down) down ;;
  *) sed -n '2,18p' "$0"; exit 2 ;;
esac
