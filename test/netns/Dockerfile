# The container the netns test runs in: a plain Debian 13 with what the package depends on and
# what the test itself uses (python3, openssl).
ARG BASE=debian:trixie
FROM ${BASE}
RUN command -v nft >/dev/null && command -v python3 >/dev/null && command -v openssl >/dev/null \
 || (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iproute2 nftables python3 openssl procps iputils-ping && rm -rf /var/lib/apt/lists/*)
