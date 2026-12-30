#!/bin/bash
# Builds dist/sekimore-gw_<version>_<arch>.deb from a release build of this checkout.
#   packaging/deb/build.sh            cargo build --release, then the package
#   BIN=path packaging/deb/build.sh   package an existing binary instead
#   ZONE_BIN=path                     the same for the program the zones' containers get
# Needs dpkg-deb, readelf, and the licence files of the Rust and the C library the programs were
# built with: those of `rustc` and libc6-dev here.
# The binary goes to /usr/lib/sekimore-gw/<version>/, /usr/bin/sekimore-gw points at it. The zones' program is next to it in zone/, where the service reads it.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo "build.sh: no version in Cargo.toml" >&2; exit 1; }
# 0.5.0-dev sorts before 0.5.0 in Debian as 0.5.0~dev
debver=${version/-/\~}
# the builder's folders are not in the programs. Encoded: a folder can have a space in its name
flags=$(printf '%s\037' "--remap-path-prefix=$root=/sekimore-gw" "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo")
if [ -z "${BIN:-}" ]; then
  CARGO_ENCODED_RUSTFLAGS=${flags%$'\037'} cargo build --release --locked -p sekimore-gw
  BIN=target/release/sekimore-gw
fi
case $(uname -m) in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "build.sh: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac
if [ -z "${ZONE_BIN:-}" ]; then
  [ "${ARCH:-$arch}" = "$arch" ] || { echo "build.sh: ARCH=$ARCH needs ZONE_BIN" >&2; exit 1; }
  # static, so that it runs in a container of any distribution; --target keeps the flag from
  # programs that only run during the build
  host=$(rustc -vV | sed -n 's/^host: //p')
  CARGO_ENCODED_RUSTFLAGS="${flags}-Ctarget-feature=+crt-static" CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --release --locked -p sekimore-gw-zone-client --target "$host"
  ZONE_BIN=target/$host/release/sekimore
fi
elf=$(readelf -dl "$ZONE_BIN")
if grep -E 'NEEDED|INTERP' <<<"$elf" >&2; then
  echo "build.sh: $ZONE_BIN is not static" >&2; exit 1
fi
arch=${ARCH:-$arch}
case $arch in
  amd64) machine='X86-64' ;;
  arm64) machine='AArch64' ;;
  *) echo "build.sh: unsupported ARCH $arch" >&2; exit 1 ;;
esac
for f in "$BIN" "$ZONE_BIN"; do
  readelf -h "$f" | grep -q "Machine:.*$machine" || { echo "build.sh: $f is not for $arch" >&2; exit 1; }
done
# the newest glibc symbol version the binary needs
glibc=$(objdump -T "$BIN" 2>/dev/null | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -n 1 || true)
glibc=${glibc:-2.34}

stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
d=$stage/pkg
install -D -m 0755 "$BIN" "$d/usr/lib/sekimore-gw/$version/sekimore-gw"
install -D -m 0755 "$ZONE_BIN" "$d/usr/lib/sekimore-gw/$version/zone/sekimore"
# it goes to other machines without this package, so the licences go with it: this project's and
# those of what is linked in, which are the crates, Rust's library and the C library
std=$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html
# Debian's own rustc has them in the package of the library
case $std in /usr/share/*) [ -e "$std" ] || std=/usr/share/doc/libstd-rust-dev/copyright ;; esac
notices=(
  "This program" packaging/deb/copyright
  "Apache License 2.0" LICENSE
  "GNU Lesser General Public License 2.1" /usr/share/common-licenses/LGPL-2.1
  "GNU C Library" /usr/share/doc/libc6-dev/copyright
  "Rust crates" THIRD-PARTY.md
  "Rust standard library" "$std"
)
for ((i = 0; i < ${#notices[@]}; i += 2)); do
  f=${notices[i + 1]}
  [ -s "$f" ] || { echo "build.sh: the licence file $f is missing" >&2; exit 1; }
  printf '\n===== %s =====\n\n' "${notices[i]}"
  cat "$f"
done > "$stage/licenses"
install -D -m 0644 "$stage/licenses" "$d/usr/lib/sekimore-gw/$version/zone/sekimore.licenses.txt"
mkdir -p "$d/usr/bin"
ln -s "../lib/sekimore-gw/$version/sekimore-gw" "$d/usr/bin/sekimore-gw"
install -D -m 0644 packaging/systemd/sekimore-gw.service "$d/usr/lib/systemd/system/sekimore-gw.service"
install -D -m 0644 packaging/gateway.yml "$d/etc/sekimore-gw/gateway.yml"
install -D -m 0644 packaging/deb/copyright "$d/usr/share/doc/sekimore-gw/copyright"
install -D -m 0644 THIRD-PARTY.md "$d/usr/share/doc/sekimore-gw/THIRD-PARTY.md"
install -D -m 0644 "$std" "$d/usr/share/doc/sekimore-gw/rust-library.copyright"
install -D -m 0644 LICENSE "$d/usr/share/doc/sekimore-gw/LICENSE"
for f in packaging/examples/*; do
  install -D -m 0644 "$f" "$d/usr/share/doc/sekimore-gw/examples/$(basename "$f")"
done
mkdir -p "$d/DEBIAN"
size=$(du -sk "$d" | cut -f1)
cat > "$d/DEBIAN/control" <<CTRL
Package: sekimore-gw
Version: $debver
Architecture: $arch
Maintainer: sekimore-gw maintainers <https://github.com/sekimore/sekimore-gw/issues>
Installed-Size: $size
Depends: libc6 (>= $glibc), ca-certificates, iproute2, nftables
Section: net
Priority: optional
Homepage: https://github.com/sekimore/sekimore-gw
Description: gateway with one tenant per wire interface
 Each tenant's interface lives in its own network namespace behind a built-in
 wire guard. DNS answers from the tenant's allow list; egress TCP is judged by
 TLS SNI or HTTP Host and connected to the name as the gateway resolves it.
CTRL
echo /etc/sekimore-gw/gateway.yml > "$d/DEBIAN/conffiles"
cat > "$d/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group sekimore-gw-admin >/dev/null || groupadd --system sekimore-gw-admin
  # enabled also when installed into an image without a running systemd
  [ -d /run/systemd/system ] && systemctl daemon-reload
  if command -v systemctl >/dev/null; then systemctl enable sekimore-gw.service >/dev/null 2>&1 || true; fi
  if [ -d /run/systemd/system ]; then
    systemctl restart sekimore-gw.service || echo "sekimore-gw: the service did not start: journalctl -u sekimore-gw" >&2
  fi
fi
SH
cat > "$d/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now sekimore-gw.service >/dev/null || true
fi
SH
cat > "$d/DEBIAN/postrm" <<'SH'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
if [ "$1" = purge ]; then rm -rf /var/lib/sekimore-gw; fi
SH
chmod 0755 "$d/DEBIAN/postinst" "$d/DEBIAN/prerm" "$d/DEBIAN/postrm"
mkdir -p dist
out=dist/sekimore-gw_${debver}_${arch}.deb
dpkg-deb --root-owner-group -Zxz --build "$d" "$out" >/dev/null
echo "$out"
