#!/bin/sh
# Black-box contract suite of the Helm agent (the Rust helm-agent binary), inside Docker (Debian 12).
#
#   sh contract/run.sh [pytest args...]        build helm-agent (debug) and run the suite
#   sh contract/run.sh bench                   latency/memory benchmark (tools/bench.py), needs HELM_CONTRACT_BIN
#
# The binary: by default `sh agent-rs/dev.sh contract build -p helm-agent` (target volume helm-rs-target-contract),
# run from /target/debug/helm-agent. HELM_CONTRACT_BIN=<path inside the repository> (for example
# agent-rs/dist/helm-agent-x86_64-linux-musl) tests another binary without building; CONTRACT_NO_BUILD=1 reuses
# the last debug build.
#
# The container has no network (--network none: nothing can reach the internet) and NET_ADMIN (real nftables in
# its own namespace).
set -eu
# `rust` was the agent selector when the suite also ran the old Python agent; still accepted.
[ "${1:-}" = rust ] && shift
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
host_repo=$( (cd "$repo" && pwd -W) 2>/dev/null || echo "$repo")
docker build -q -t helm-contract:1 -f "$host_repo/contract/Dockerfile" "$host_repo/contract" >/dev/null
mount=
if [ -n "${HELM_CONTRACT_BIN:-}" ]; then
  bin=/src/${HELM_CONTRACT_BIN#./}
else
  [ -n "${CONTRACT_NO_BUILD:-}" ] || sh "$repo/agent-rs/dev.sh" contract build -p helm-agent </dev/null
  mount="-v helm-rs-target-contract:/target:ro"
  bin=/target/debug/helm-agent
fi
if [ "${1:-}" = bench ]; then
  set -- python3 tools/bench.py
else
  [ $# -gt 0 ] || set -- -q
  set -- python3 -m pytest "$@"
fi
MSYS_NO_PATHCONV=1 exec docker run --rm --network none --cap-add NET_ADMIN \
  --add-host shop.example.test:93.184.216.34 --add-host cf.example.test:104.16.0.1 \
  -v "$host_repo:/src:ro" $mount \
  -e HELM_CONTRACT_BIN="$bin" -e HELM_CONTRACT_STRICT="${HELM_CONTRACT_STRICT:-1}" \
  -w /src/contract helm-contract:1 "$@"
