#!/usr/bin/env bash
# Fetch pinned toolchains (Go, Node, Rust) and build the compiled adapters.
# Everything is written under .runtime/ (git-ignored).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUNTIME_DIR=${SHCONF_VECTORS_RUNTIME_DIR:-"$ROOT/.runtime"}
TOOLCHAINS_DIR="$RUNTIME_DIR/toolchains"
ADAPTERS_DIR="$RUNTIME_DIR/adapters"
BIN_DIR="$ADAPTERS_DIR/bin"
NODE_MODULES="$ADAPTERS_DIR/node_modules"
NODE_DIR="$ADAPTERS_DIR/node"

NODE_VERSION="v24.24.0"
NODE_SHA256_X64="e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17"
NODE_SSH2_CONFIG_VERSION="0.1.0"
NODE_SSH2_CONFIG_SHA256="71c7ab8dffa162a14ea94cf2a2fe2a7d026a0c4759f9ae917126868305f7e737"
GO_VERSION="1.27.5"
RUST_VERSION="1.101.0"

log() { printf '==> %s\n' "$*"; }

download() {
  local url=$1 dest=$2
  if [ -s "$dest" ]; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "error: curl or wget is required to download $url" >&2
    exit 1
  fi
}

mkdir -p "$TOOLCHAINS_DIR" "$BIN_DIR" "$NODE_MODULES"

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) NODE_ARCH="x64"; GO_ARCH="amd64" ;;
  aarch64|arm64) NODE_ARCH="arm64"; GO_ARCH="arm64" ;;
  *) echo "error: unsupported architecture: $arch" >&2; exit 1 ;;
esac

# --------------------------------------------------------------------- Node
NODE_BIN=""
if [ -x "$TOOLCHAINS_DIR/node/bin/node" ] && \
   [ "$("$TOOLCHAINS_DIR/node/bin/node" --version 2>/dev/null || true)" = "$NODE_VERSION" ]; then
  NODE_BIN="$TOOLCHAINS_DIR/node/bin/node"
elif command -v node >/dev/null 2>&1 && \
     [ "$(node --version 2>/dev/null || true)" = "$NODE_VERSION" ]; then
  NODE_BIN=$(command -v node)
fi
if [ -z "$NODE_BIN" ]; then
  log "Installing Node $NODE_VERSION into $TOOLCHAINS_DIR/node"
  rm -rf "$TOOLCHAINS_DIR/node"
  mkdir -p "$TOOLCHAINS_DIR/node"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sshconf-vectors-node.XXXXXX")
  url="https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-$NODE_ARCH.tar.xz"
  download "$url" "$tmp/node.tar.xz"
  if [ "$NODE_ARCH" = "x64" ]; then
    echo "$NODE_SHA256_X64  $tmp/node.tar.xz" | sha256sum -c - >/dev/null
  fi
  tar -xJf "$tmp/node.tar.xz" -C "$TOOLCHAINS_DIR/node" --strip-components=1
  rm -rf "$tmp"
  NODE_BIN="$TOOLCHAINS_DIR/node/bin/node"
fi
NODE_BIN=$(readlink -f "$NODE_BIN")
ln -sfn "$NODE_BIN" "$BIN_DIR/node"
log "Node: $("$BIN_DIR/node" --version) ($NODE_BIN)"

if [ ! -f "$NODE_MODULES/ssh2-config/package.json" ] || \
   ! grep -q "\"version\": \"$NODE_SSH2_CONFIG_VERSION\"" "$NODE_MODULES/ssh2-config/package.json"; then
  log "Installing npm ssh2-config@$NODE_SSH2_CONFIG_VERSION"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sshconf-vectors-npm.XXXXXX")
  url="https://registry.npmjs.org/ssh2-config/-/ssh2-config-$NODE_SSH2_CONFIG_VERSION.tgz"
  download "$url" "$tmp/ssh2-config.tgz"
  echo "$NODE_SSH2_CONFIG_SHA256  $tmp/ssh2-config.tgz" | sha256sum -c - >/dev/null
  tar -xzf "$tmp/ssh2-config.tgz" -C "$tmp"
  rm -rf "$NODE_MODULES/ssh2-config"
  mv "$tmp/package" "$NODE_MODULES/ssh2-config"
  rm -rf "$tmp"
fi

# ----------------------------------------------------------------------- Go
if [ -x "$TOOLCHAINS_DIR/go/bin/go" ] && \
   "$TOOLCHAINS_DIR/go/bin/go" version 2>/dev/null | grep -q "go$GO_VERSION "; then
  GO_BIN="$TOOLCHAINS_DIR/go/bin/go"
elif command -v go >/dev/null 2>&1 && \
     go version 2>/dev/null | grep -q "go$GO_VERSION "; then
  GO_BIN=$(command -v go)
else
  log "Installing Go $GO_VERSION into $TOOLCHAINS_DIR/go"
  rm -rf "$TOOLCHAINS_DIR/go"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sshconf-vectors-go.XXXXXX")
  download "https://go.dev/dl/go$GO_VERSION.linux-$GO_ARCH.tar.gz" "$tmp/go.tar.gz"
  tar -xzf "$tmp/go.tar.gz" -C "$TOOLCHAINS_DIR"
  rm -rf "$tmp"
  GO_BIN="$TOOLCHAINS_DIR/go/bin/go"
fi
export GOROOT=$("$GO_BIN" env GOROOT)
export PATH="$(dirname "$GO_BIN"):$PATH"
export GOPATH="$RUNTIME_DIR/go"
export GOMODCACHE="$GOPATH/pkg/mod"
export GOCACHE="$RUNTIME_DIR/go-cache"
export GOTOOLCHAIN=local
export CGO_ENABLED=0
log "Go: $("$GO_BIN" version); building go-adapter (kevinburke/ssh_config v1.6.0)"
(
  cd "$ROOT/adapters/go"
  "$GO_BIN" build -trimpath -ldflags "-s -w" -o "$BIN_DIR/go-adapter" .
)

# --------------------------------------------------------------------- Rust
CARGO_BIN=""
RUST_LOCAL=0
if [ -x "$TOOLCHAINS_DIR/cargo/bin/cargo" ] && [ -x "$TOOLCHAINS_DIR/cargo/bin/rustc" ]; then
  if RUSTUP_HOME="$TOOLCHAINS_DIR/rustup" CARGO_HOME="$TOOLCHAINS_DIR/cargo" \
     "$TOOLCHAINS_DIR/cargo/bin/rustc" --version 2>/dev/null | grep -q "^rustc $RUST_VERSION "; then
    CARGO_BIN="$TOOLCHAINS_DIR/cargo/bin/cargo"
    RUST_LOCAL=1
  fi
fi
if [ -z "$CARGO_BIN" ] && command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; then
  if rustc --version 2>/dev/null | grep -q "^rustc $RUST_VERSION "; then
    CARGO_BIN=$(command -v cargo)
  fi
fi
if [ -z "$CARGO_BIN" ]; then
  log "Installing Rust $RUST_VERSION into $TOOLCHAINS_DIR"
  export CARGO_HOME="$TOOLCHAINS_DIR/cargo"
  export RUSTUP_HOME="$TOOLCHAINS_DIR/rustup"
  mkdir -p "$CARGO_HOME" "$RUSTUP_HOME"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sshconf-vectors-rust.XXXXXX")
  download "https://sh.rustup.rs" "$tmp/rustup-init.sh"
  sh "$tmp/rustup-init.sh" -y --profile minimal --default-toolchain "$RUST_VERSION" --no-modify-path
  rm -rf "$tmp"
  CARGO_BIN="$CARGO_HOME/bin/cargo"
  RUST_LOCAL=1
fi
if [ "$RUST_LOCAL" = "1" ]; then
  export CARGO_HOME="$TOOLCHAINS_DIR/cargo"
  export RUSTUP_HOME="$TOOLCHAINS_DIR/rustup"
fi
export CARGO_TARGET_DIR="$RUNTIME_DIR/rust-target"
log "Rust: $("$(dirname "$CARGO_BIN")/rustc" --version 2>/dev/null || "$CARGO_BIN" --version); building rust-adapter (russh-config 0.67.0)"
(
  cd "$ROOT/adapters/rust"
  "$CARGO_BIN" build --release --locked
)
cp "$CARGO_TARGET_DIR/release/rust-adapter" "$BIN_DIR/rust-adapter"
chmod +x "$BIN_DIR/go-adapter" "$BIN_DIR/rust-adapter"

"$BIN_DIR/go-adapter" --version
"$BIN_DIR/rust-adapter" --version
log "Adapters ready under $ADAPTERS_DIR"
