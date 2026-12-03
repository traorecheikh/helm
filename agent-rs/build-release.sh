#!/bin/sh
# Build the release: a static musl executable with the PWA embedded (when pwa/dist exists), plus the tarball the
# installer consumes.
#
#   sh agent-rs/build-release.sh                 -> x86_64
#   ARCH=aarch64 sh agent-rs/build-release.sh    -> aarch64 (native arm64 build in an emulated arm64 container:
#                                                   slow on an x86 host, needs Docker's QEMU binfmt support)
#
# Output in agent-rs/dist/:
#   helm-agent-<arch>-linux-musl                  the binary (static-pie, stripped)
#   helm-agent-<version>-<arch>-linux-musl.tar.gz helm-agent + helm-agent.service (see STATUS.md "Release")
#   *.sha256                                      checksums of both
#
# Release profile: lto=fat, codegen-units=1, strip, panic=unwind (a panicking handler must stay a 500).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
host_dir=$( (cd "$here" && pwd -W) 2>/dev/null || echo "$here")
arch=${ARCH:-x86_64}
case $arch in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
  *) echo "build-release.sh: ARCH must be x86_64 or aarch64" >&2; exit 2 ;;
esac
target=$arch-unknown-linux-musl
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/Cargo.toml" | head -n 1)
name=helm-agent-$arch-linux-musl
tarball=helm-agent-$version-$arch-linux-musl.tar.gz
mkdir -p "$here/dist"
# A release without the web app would serve a placeholder page at /helm/: refuse it.
[ -f "$here/pwa/dist/index.html" ] || [ "${ALLOW_NO_PWA:-0}" = 1 ] || {
  echo "build-release.sh: agent-rs/pwa/dist is missing: (cd agent-rs/pwa && bun install && bun run build) first" >&2
  exit 1
}
image=helm-rs-dev-$arch:1
registry=helm-rs-registry
[ "$arch" = x86_64 ] || registry=helm-rs-registry-$arch
if ! docker image inspect "$image" >/dev/null 2>&1; then
  MSYS_NO_PATHCONV=1 docker build -q --platform "$platform" -t "$image" --build-arg "MUSL_TARGET=$target" \
    -f "$host_dir/Dockerfile.dev" "$host_dir" >/dev/null
fi
MSYS_NO_PATHCONV=1 docker run --rm -i --platform "$platform" \
  -v "$host_dir:/work" \
  -v "$registry:/usr/local/cargo/registry" \
  -v "helm-rs-target-release-$arch:/target" \
  -e CARGO_TARGET_DIR=/target -w /work "$image" sh -c "
  set -eu
  rustup target add $target >/dev/null 2>&1 || true
  cargo build --release --locked --target $target -p helm-agent
  cp /target/$target/release/helm-agent /work/dist/$name
  /work/dist/$name --version
  # Staged outside the bind mount: a Windows host mount does not keep Unix modes.
  pkg=\$(mktemp -d)
  cp /work/dist/$name \$pkg/helm-agent
  cp /work/packaging/helm-agent.service \$pkg/helm-agent.service
  chmod 755 \$pkg/helm-agent
  chmod 644 \$pkg/helm-agent.service
  tar -C \$pkg --owner=0 --group=0 --numeric-owner --mtime=@0 -czf /tmp/$tarball helm-agent helm-agent.service
  rm -rf \$pkg
  cd /work/dist
  cp /tmp/$tarball $tarball
  tar -tvzf $tarball
  sha256sum $name > $name.sha256
  sha256sum $tarball > $tarball.sha256
  ls -l $name $tarball
"
