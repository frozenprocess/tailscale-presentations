#!/usr/bin/env bash
# install-runsc.sh installs gVisor on a containerd node and registers the
# three runsc handlers that k8s/10-runtimeclasses.yaml uses:
#
#   runsc        default runsc
#   runsc-nonet  network none, may connect to host Unix sockets (agents)
#   runsc-uds    pod network, may create host Unix sockets (brokers)
#
# Run it as root on the node. Arguments:
#   $1  containerd config file to extend (default /etc/containerd/config.toml).
#       Or "--download-only DIR": only fetch and check runsc and its shim
#       into DIR, as any user, for copying to a node without zstd.
#       For k3s, pass /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl;
#       the script then writes k3s's base template line first if the file
#       is new, and you restart k3s yourself.
#
# GVISOR_RELEASE picks the release (default: latest); the tarball is
# checked against its published SHA-512 sum. GVISOR_ARCH picks the
# node's architecture, x86_64 or aarch64 (default: this machine's), for
# a download made on another machine, such as a Mac for a kind node. GVISOR_BIN_DIR, if set,
# names a directory that already holds runsc and containerd-shim-runsc-v1,
# and nothing is downloaded. Afterwards, label the node:
#   kubectl label node NAME sandbox.gvisor/enabled=true
set -euo pipefail

CONFIG=${1:-/etc/containerd/config.toml}
RELEASE=${GVISOR_RELEASE:-latest}
ARCH=${GVISOR_ARCH:-$(uname -m)}
# gVisor names its builds as Linux does; macOS calls aarch64 arm64.
[ "$ARCH" = arm64 ] && ARCH=aarch64
URL="https://storage.googleapis.com/gvisor/releases/release/$RELEASE/$ARCH"
OPTS_DIR=/etc/agentcage
MARKER="# agentcage runsc handlers"
HERE="$(cd "$(dirname "$0")" && pwd)"

# download fetches the release tarball, checks it against its published
# SHA-512 sum and unpacks runsc and its containerd shim into $1. It uses
# only tools found on Linux and macOS (shasum where sha512sum is absent).
download() {
  local dir=$1 sum=(sha512sum)
  command -v zstd >/dev/null || { echo "zstd is needed to unpack gVisor; or set GVISOR_BIN_DIR" >&2; exit 1; }
  command -v sha512sum >/dev/null || sum=(shasum -a 512)
  (cd "$dir" &&
    curl -fsSLO "$URL/gvisor.tar.zstd" &&
    curl -fsSLO "$URL/gvisor.tar.zstd.sha512" &&
    "${sum[@]}" -c gvisor.tar.zstd.sha512 >/dev/null &&
    zstd -dcq gvisor.tar.zstd | tar -xf -) ||
    { echo "downloading gVisor for $ARCH from $URL failed" >&2; exit 1; }
}

# install_binaries installs runsc and the shim, from GVISOR_BIN_DIR if it
# is set (for nodes without zstd, such as kind's) or from a download.
install_binaries() {
  local src=${GVISOR_BIN_DIR:-}
  if [ -z "$src" ]; then
    src="$(mktemp -d)"
    trap 'rm -rf "$src"' RETURN
    download "$src"
  fi
  install -m 0755 "$src/runsc" "$src/containerd-shim-runsc-v1" /usr/local/bin/
  # Recent releases split the sandbox into helper binaries that runsc
  # looks for in gvisor-bin next to itself.
  if [ -d "$src/gvisor-bin" ]; then
    install -d -m 0755 /usr/local/bin/gvisor-bin
    install -m 0755 "$src"/gvisor-bin/* /usr/local/bin/gvisor-bin/
  fi
  echo "installed $(/usr/local/bin/runsc --version | head -1)"
}

# plugin_prefix prints the CRI runtime plugin path for the config's
# schema: containerd 2.x (config version 3) or 1.x (version 2).
plugin_prefix() {
  if grep -q '^version *= *2' "$CONFIG" 2>/dev/null; then
    echo "plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes"
  else
    echo "plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes"
  fi
}

register() {
  if grep -qF "$MARKER" "$CONFIG" 2>/dev/null; then
    echo "$CONFIG already has the handlers"
    return
  fi
  if [ ! -e "$CONFIG" ] && [[ "$CONFIG" == *.tmpl ]]; then
    echo '{{ template "base" . }}' >"$CONFIG"
  fi
  local p
  p="$(plugin_prefix)"
  cat >>"$CONFIG" <<TOML

$MARKER
[$p.runsc]
  runtime_type = "io.containerd.runsc.v1"
[$p.runsc-nonet]
  runtime_type = "io.containerd.runsc.v1"
[$p.runsc-nonet.options]
  TypeUrl = "io.containerd.runsc.v1.options"
  ConfigPath = "$OPTS_DIR/runsc-nonet.toml"
[$p.runsc-uds]
  runtime_type = "io.containerd.runsc.v1"
[$p.runsc-uds.options]
  TypeUrl = "io.containerd.runsc.v1.options"
  ConfigPath = "$OPTS_DIR/runsc-uds.toml"
TOML
  echo "registered runsc, runsc-nonet and runsc-uds in $CONFIG"
}

if [ "${1:-}" = --download-only ]; then
  mkdir -p "${2:?--download-only needs a directory}"
  download "$2"
  exit
fi
install_binaries
install -d -m 0755 "$OPTS_DIR"
install -m 0644 "$HERE/runsc-nonet.toml" "$HERE/runsc-uds.toml" "$OPTS_DIR/"
install -d -m 0711 /run/cage
register
if [[ "$CONFIG" == *.tmpl ]]; then
  echo "now restart k3s (systemctl restart k3s); running pods keep running"
else
  systemctl restart containerd
  echo "containerd restarted"
fi
