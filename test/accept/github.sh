#!/bin/bash
# The gateway against the real GitHub, in a throwaway container. A person signs in once. Before that it
# says what it does and what the sign-in means, and asks.
#   test/accept/github.sh [path/to.deb]
# Without a package it builds one, in a container as well. Needs Docker and nothing else, and leaves
# two private repositories to delete: it says where. What it does at GitHub is in github.py.
# ./github-acceptance gets github.md (every command and its answer), rows and github.log, without the token.
# It takes no token that is there already, not from the environment and not from gh: only a new sign-in.
set -euo pipefail
# in a dev container the Docker of another machine would do this, beside a relay that is in use
if [ -e /.dockerenv ] || [ -e /run/.containerenv ] || [ -n "${REMOTE_CONTAINERS:-}${SEKIMORE_TOKEN:-}" ]; then
  echo "this is a container. Run it on your own machine, in a terminal outside of any dev container" >&2
  exit 1
fi
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
if [ $# -ge 1 ]; then
  deb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
else
  echo "building the package, which takes some minutes"
  # what is built stays in a volume: target/ of the checkout can be of another system
  docker run --rm -v "$root:/src" -v sekimore-gw-acceptance:/src/target -w /src rust:1.89-trixie \
    packaging/deb/build.sh | tail -n 1
  deb=$(ls -t "$root"/dist/*.deb | head -n 1)
fi
out=$PWD/github-acceptance
mkdir -p "$out"
img=sekimore-gw-netns-test
docker build -q ${BASE:+--build-arg "BASE=$BASE"} -t "$img" "$here/../netns" >/dev/null
docker run --rm -i --privileged --entrypoint bash -e CLIENT_ID -e CI_REPO \
  -v "$here/../netns:/t:ro" -v "$here:/a:ro" -v "$deb:/pkg/gw.deb:ro" -v "$out:/out" "$img" -c '
    set -e
    dpkg -i /pkg/gw.deb >/dev/null
    ip netns add zone-a
    ip link add wa address 02:00:5e:10:01:01 type veth peer name wa-z address 02:00:5e:10:01:02
    ip link set wa-z netns zone-a
    ip -n zone-a link set wa-z name eth0
    ip -n zone-a addr add 10.100.1.2/24 dev eth0
    ip -n zone-a link set eth0 up; ip -n zone-a link set lo up
    ip -n zone-a route add default via 10.100.1.1
    : > /tmp/gw.log
    PYTHONPATH=/t exec python3 -B /a/github.py /out /tmp/gw.log'
