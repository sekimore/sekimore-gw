#!/bin/bash
# Runs run.sh in a privileged Debian 13 container against a .deb built from this checkout.
#   test/netns/in-docker.sh [path/to.deb]    default: build one with packaging/deb/build.sh
#   BASE=<image> to start from an image that already has the tools (no apt in the container)
# Writes test/netns/out/summary.md and gw.log.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
deb=${1:-}
if [ -z "$deb" ]; then deb=$("$root/packaging/deb/build.sh" | tail -n 1); fi
deb=$(cd "$(dirname "$deb")" && pwd)/$(basename "$deb")
img=sekimore-gw-netns-test
docker build -q --build-arg "BASE=${BASE:-debian:trixie}" -t "$img" "$here" >/dev/null
mkdir -p "$here/out"
rc=0
docker run --rm --privileged --entrypoint bash \
  -v "$here:/t:ro" -v "$deb:/pkg/$(basename "$deb"):ro" -v "$here/out:/out" \
  "$img" /t/run.sh "/pkg/$(basename "$deb")" /out || rc=$?
exit $rc
