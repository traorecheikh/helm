#!/bin/sh
# Run cargo for agent-rs inside Linux (Docker). Works from Linux, macOS and Git Bash on Windows.
#
#   sh agent-rs/dev.sh <volume-tag> <cargo args...>
#   sh agent-rs/dev.sh shield test -p helm-shield
#   sh agent-rs/dev.sh arch clippy --workspace --all-targets -- -D warnings
#   sh agent-rs/dev.sh arch run -p helm-agent -- openapi
#
# <volume-tag> names a private target directory (Docker volume helm-rs-target-<tag>): give every parallel
# worker its own tag so nobody waits on another's Cargo build lock. The registry cache is shared.
# Set DEV_SH_CMD=sh to run an arbitrary shell command instead of cargo, e.g.
#   DEV_SH_CMD=sh sh agent-rs/dev.sh arch -c 'ls /work'
set -eu
if [ $# -lt 2 ]; then
  echo "usage: sh agent-rs/dev.sh <volume-tag> <cargo args...>" >&2
  exit 2
fi
tag=$1
shift
case $tag in *[!A-Za-z0-9_-]*|'') echo "dev.sh: the volume tag must be [A-Za-z0-9_-]+" >&2; exit 2;; esac
here=$(cd "$(dirname "$0")" && pwd)
host_dir=$( (cd "$here" && pwd -W) 2>/dev/null || echo "$here")
image=helm-rs-dev:1
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker build -q -t "$image" -f "$host_dir/Dockerfile.dev" "$host_dir" >/dev/null
fi
tty=
[ -t 0 ] && [ -t 1 ] && tty=-t
cmd=${DEV_SH_CMD:-cargo}
MSYS_NO_PATHCONV=1 exec docker run --rm -i $tty \
  -v "$host_dir:/work" \
  -v helm-rs-registry:/usr/local/cargo/registry \
  -v helm-rs-git:/usr/local/cargo/git \
  -v "helm-rs-target-$tag:/target" \
  -e CARGO_TARGET_DIR=/target \
  -e RUST_BACKTRACE=1 \
  -e RUST_LOG \
  -w /work \
  "$image" $cmd "$@"
