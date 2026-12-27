#!/usr/bin/env bash
# Build pinned upstream OpenSSH binaries into .runtime/openssh/<version>/bin/ssh.
#
# The build runs inside a digest-pinned ubuntu:24.04 container so the resulting
# binaries link against a known glibc/OpenSSL 3 runtime. The same container
# image is used at oracle time with --network none. Binaries are only ever
# executed in that container (or a compatible glibc >= 2.39 / OpenSSL 3 host).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUNTIME_DIR=${SHCONF_VECTORS_RUNTIME_DIR:-"$ROOT/.runtime"}
OUT_DIR="$RUNTIME_DIR/openssh"
BUILDER_IMAGE="ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"

# Pinned upstream portable releases and tarball SHA-256 digests.
VERSIONS=("9.6p1" "9.9p2" "10.2p1")
declare -A SHA256=(
  ["9.6p1"]="910211c07255a8c5ad654391b40ee59800710dd8119dd5362de09385aa7a777c"
  ["9.9p2"]="91aadb603e08cc285eddf965e1199d02585fa94d994d6cae5b41e1721e215673"
  ["10.2p1"]="ccc42c0419937959263fa1dbd16dafc18c56b984c03562d2937ce56a60f798b2"
)

log() { printf '==> %s\n' "$*"; }

force=0
[ "${1:-}" = "--force" ] && force=1

mkdir -p "$OUT_DIR"
missing=0
for v in "${VERSIONS[@]}"; do
  if [ ! -x "$OUT_DIR/$v/bin/ssh" ]; then
    missing=1
  fi
done
if [ "$missing" = "0" ] && [ "$force" = "0" ]; then
  log "OpenSSH binaries already present under $OUT_DIR"
  exit 0
fi
if [ "$missing" = "1" ] && [ "$force" = "0" ]; then
  # Remove partial/stale versions so the builder owns the whole tree.
  log "Building pinned OpenSSH: ${VERSIONS[*]}"
  docker run --rm -v "$OUT_DIR:/out" "$BUILDER_IMAGE" \
    bash -c 'find /out -mindepth 1 -maxdepth 1 -exec rm -rf {} +' >/dev/null 2>&1 || true
fi

spec=""
for v in "${VERSIONS[@]}"; do
  spec+="$v:${SHA256[$v]} "
done

log "Builder image: $BUILDER_IMAGE"
docker run --rm \
  -e VERSION_SPEC="$spec" \
  -v "$OUT_DIR:/out" \
  "$BUILDER_IMAGE" \
  bash -euc '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      build-essential libssl-dev zlib1g-dev ca-certificates curl >/dev/null
    for item in $VERSION_SPEC; do
      v=${item%%:*}
      sha=${item##*:}
      tmp=$(mktemp -d)
      url="https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$v.tar.gz"
      echo "==> building OpenSSH $v"
      curl -fsSL --retry 3 --max-time 180 "$url" -o "$tmp/openssh.tar.gz"
      echo "$sha  $tmp/openssh.tar.gz" | sha256sum -c - >/dev/null
      tar -xzf "$tmp/openssh.tar.gz" -C "$tmp"
      (
        cd "$tmp/openssh-$v"
        ./configure --prefix="/out/$v" --without-pam --disable-etc-default-login >"$tmp/configure.log" 2>&1
        make -j"$(nproc)" ssh >"$tmp/make.log" 2>&1 || { tail -60 "$tmp/make.log"; exit 1; }
        install -D -m 755 ssh "/out/$v/bin/ssh"
      )
      rm -rf "$tmp"
    done
    chown -R 1000:1000 /out
    for v in 9.6p1 9.9p2 10.2p1; do /out/$v/bin/ssh -V; done
  '

log "OpenSSH binaries ready under $OUT_DIR"
