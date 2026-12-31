# The container the netns test runs in: a plain Debian 13 with what the package depends on and
# what the test itself uses (python3, openssl, git, curl, ssh-agent, squid).
# pinned by digest; BASE= overrides it
ARG BASE=debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
FROM ${BASE}
RUN command -v nft >/dev/null && command -v python3 >/dev/null && command -v openssl >/dev/null \
 && command -v git >/dev/null && command -v curl >/dev/null && command -v ssh-agent >/dev/null && command -v update-ca-certificates >/dev/null && command -v squid >/dev/null \
 || (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git iproute2 nftables openssh-client python3 openssl procps iputils-ping squid-openssl && rm -rf /var/lib/apt/lists/*)
