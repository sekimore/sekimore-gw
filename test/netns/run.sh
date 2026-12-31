#!/bin/bash
# The netns stage of sekimore-gw's tests: the real service from the .deb, two zones on veth
# wires, a fake upstream, and the acceptance rows. Runs as root in a privileged Linux container
# (in-docker.sh starts one) or a throwaway VM; it changes the host's network namespaces.
#   run.sh <sekimore-gw.deb> [out dir]
# Writes <out>/summary.md (PASS / FAIL / INFO per row) and <out>/gw.log. Exit 1 on any FAIL.
#
# Every attack row first checks that its frames reached the tenant's lan0 (a guard counter
# moved); if not it is FAIL, since "nothing changed" would prove nothing. Deny rows come with an
# allow row as control.
set -u
DEB=$1
OUT=${2:-/tmp/gw-netns}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
ROWS=$OUT/rows; : > "$ROWS"
LOG=$OUT/gw.log; : > "$LOG"
T0=$(date +%s)
fails=0
row() {
  printf '%-5s %-34s %s\n' "$2" "$1" "$(echo "$3" | cut -c1-300)"
  printf '| %s | %s | %s |\n' "$1" "$2" "$(echo "$3" | tr '\n|' ' /' | cut -c1-600)" >> "$ROWS"
  [ "$2" = FAIL ] && fails=$((fails + 1))
  return 0
}
die() { echo "run.sh: $*" >&2; exit 2; }
PROBE="python3 $here/probe.py"
WA="python3 $here/wire-attack.py"
za() { ip netns exec zone-a "$@"; }
zb() { ip netns exec zone-b "$@"; }
GA=10.100.1.1 SB=10.100.1.2 GB=10.100.2.1 TR=10.100.2.2
GA_MAC=02:00:5e:10:01:01 SB_MAC=02:00:5e:10:01:02 GB_MAC=02:00:5e:10:02:01 TR_MAC=02:00:5e:10:02:02
GOOD=198.51.100.10 ELSE=198.51.100.20 GIT=198.51.100.30 UPDNS=198.51.100.53
CONF=/etc/sekimore-gw/gateway.yml

cleanup() {
  pkill -f 'sekimore-gw serve' 2>/dev/null
  pkill -f "$here/servers.py" 2>/dev/null
  for n in zone-a zone-b wan gwt-a gwt-b gwt-c gwt-d gw-parked; do ip netns delete "$n" 2>/dev/null; done
  ip link delete wan0 2>/dev/null; ip link delete near0 2>/dev/null
  for l in $(ip -o link show | awk -F': ' '{ print $2 }' | grep -E '^(wa|wb|wc|gx)' | cut -d@ -f1); do ip link delete "$l" 2>/dev/null; done
}
cleanup

# --- gw.deb.install
if out=$(dpkg -i "$DEB" 2>&1) && v=$(/usr/bin/sekimore-gw --version 2>&1); then
  files=$(for f in /usr/lib/systemd/system/sekimore-gw.service /usr/share/doc/sekimore-gw/copyright /usr/share/doc/sekimore-gw/THIRD-PARTY.md /usr/share/doc/sekimore-gw/examples/10-sekimore-gw-wire.network $CONF; do [ -f "$f" ] || echo "missing $f"; done)
  chk=$(/usr/bin/sekimore-gw config check 2>&1)
  if [ -z "$files" ] && [ "$chk" = "ok tenants=0" ]; then
    row gw.deb.install PASS "dpkg -i $(basename "$DEB"): $v; unit, copyright, THIRD-PARTY.md, the network manager examples and the default config installed (config check: $chk). No systemd in this container: the service is started by hand below"
  else
    row gw.deb.install FAIL "$files; config check: $chk"
  fi
else
  row gw.deb.install FAIL "$(echo "$out" | tail -n 3)"
  die "the package did not install"
fi

# --- the fake upstream (namespace wan, 198.51.100.0/24) and two zones on veth wires
ip netns add wan
ip link add wan0 type veth peer name wan1
ip link set wan1 netns wan
ip addr add 198.51.100.1/24 dev wan0; ip link set wan0 up
ip -n wan link set wan1 name eth0
for a in $GOOD $ELSE $GIT 198.51.100.40 $UPDNS; do ip -n wan addr add $a/24 dev eth0; done
# private addresses behind a route, not in a network of the service itself; and one that is
for a in 10.20.0.10 10.20.0.30 10.21.0.10; do ip -n wan addr add $a/32 dev eth0; done
ip link add near0 type dummy; ip addr add 192.168.127.2/24 dev near0; ip link set near0 up
ip -n wan link set eth0 up; ip -n wan link set lo up
for r in 10.20.0.0/15 100.100.0.0/16; do ip route add $r via $GOOD dev wan0; done
ip -n wan route add default via 198.51.100.1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=upstream.test \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" >/dev/null 2>&1 || die "openssl"
ip netns exec wan python3 "$here/servers.py" --cert "$OUT/cert.pem" --key "$OUT/key.pem" > "$OUT/servers.log" 2>&1 &
for x in a:1 b:2; do
  z=${x%:*} n=${x#*:}
  ip netns add zone-$z
  ip link add w$z address 02:00:5e:10:0$n:01 type veth peer name w$z-z address 02:00:5e:10:0$n:02
  ip link set w$z-z netns zone-$z
  ip -n zone-$z link set w$z-z name eth0
  ip -n zone-$z addr add 10.100.$n.2/24 dev eth0
  ip -n zone-$z link set eth0 up; ip -n zone-$z link set lo up
  ip -n zone-$z route add default via 10.100.$n.1
done
for _ in $(seq 50); do grep -q 'servers up' "$OUT/servers.log" && break; sleep 0.1; done

config() {  # config <extra line for tenant a> <allow_domains of b, or "-" for no tenant b>
  cat <<YML
mode: standalone
dns:
  upstream: [$UPDNS]
deny: [203.0.113.0/24]
tenants:
  - name: a
    mac: "$GA_MAC"
    address: $GA/24
    peer: { mac: "$SB_MAC", address: $SB }
    allow_domains: [allowed.example, private.example, linklocal.example, self.example, range.example]
$1
YML
  [ "$2" = - ] && return
  cat <<YML
  - name: b
    mac: "$GB_MAC"
    address: $GB/24
    peer: { mac: "$TR_MAC", address: $TR }
    allow_domains: [$2]
    allow_tcp: ["git.example:22"]
YML
}
B_RULES="allowed.example, b-only.example"
config "" "$B_RULES" > $CONF

answers() { "$@" | sed -n 's/^ok rcode=0 answers=\(.\)/\1/p'; }
# wait_dns <deadline secs>: until both zones get an answer from their gateway; prints the time
ms() { echo $(( $(date +%s%N) / 1000000 )); }
secs() { printf '%d.%03d' $(( $1 / 1000 )) $(( $1 % 1000 )); }
wait_dns() {
  _s=$(ms)
  _end=$(( _s + $1 * 1000 ))
  while :; do
    _a=$(za $PROBE dns $GA allowed.example --timeout 0.2)
    _b=$(zb $PROBE dns $GB allowed.example --timeout 0.2)
    case "$_a$_b" in *"answers=$GOOD"*"answers=$GOOD"*) break ;; esac
    [ "$(ms)" -gt "$_end" ] && { echo timeout; return 1; }
    sleep 0.02
  done
  secs $(( $(ms) - _s ))
}
# the service runs with what the unit gives it: its capability bounding set and supplementary
# groups (no systemd in the container, so setpriv stands in)
UNIT=/usr/lib/systemd/system/sekimore-gw.service
CAPS=$(sed -n 's/^CapabilityBoundingSet=//p' $UNIT | tr 'A-Z' 'a-z' | sed 's/cap_//g; s/ /,+/g')
GROUPS_=$(sed -n 's/^SupplementaryGroups=//p' $UNIT | xargs -n1 getent group | cut -d: -f3 | paste -sd,)
start_gw() {
  setpriv --bounding-set "-all,+$CAPS" ${GROUPS_:+--groups "$GROUPS_"} /usr/bin/sekimore-gw serve >> "$LOG" 2>&1 &
  GW_PID=$!
}

# --- gw.start.time: from starting the process to both tenants answering DNS
s0=$(ms)
start_gw
if w=$(wait_dns 10); then
  total_ms=$(( $(ms) - s0 )); total=$(secs $total_ms)
  ready=$(grep -o 'ready tenants=[^ ]* secs=[0-9.]*' "$LOG" | tail -n 1)
  if [ "$total_ms" -lt 1000 ]; then row gw.start.time PASS "${total}s from exec to both tenants answering DNS (service: $ready)"
  else row gw.start.time FAIL "${total}s from exec to both tenants answering DNS, want < 1s (service: $ready)"; fi
else
  row gw.start.time FAIL "no DNS answer within 10s; log: $(tail -n 3 "$LOG")"
  die "the service did not come up"
fi
row gw.cli INFO "status: $(sekimore-gw status 2>&1); tenants: $(sekimore-gw tenants 2>&1 | tr '\n' ';'); the service runs with $(grep -E '^(CapBnd|Groups)' /proc/$GW_PID/status | tr '\t\n' '  ')(bounding set $CAPS from the unit)"

# --- api.not-on-wire: the service listens on IP only in the tenant namespaces, only DNS and egress
gwsocks() { "$@" ss -Hltunp 2>/dev/null | grep 'sekimore-gw' | awk '{ print $1, $5 }' | sort | tr '\n' ',' ; }
root_l=$(gwsocks)
a_l=$(gwsocks ip netns exec gwt-a)
b_l=$(gwsocks ip netns exec gwt-b)
api_root=$(ss -Hxlp 2>/dev/null | grep -c 'api.sock')
api_a=$(ip netns exec gwt-a ss -Hxlp 2>/dev/null | grep -c 'api.sock')
want_a="tcp $GA:15001,tcp $GA:53,udp $GA:53,"
want_b="tcp $GB:15001,tcp $GB:53,udp $GB:53,"
if [ -z "$root_l" ] && [ "$a_l" = "$want_a" ] && [ "$b_l" = "$want_b" ] && [ "$api_root" -ge 1 ] && [ "$api_a" = 0 ] && [ -S /run/sekimore-gw/api.sock ]; then
  row api.not-on-wire PASS "no TCP/UDP listener in the service's namespace; gwt-a: ${a_l%,}; gwt-b: ${b_l%,}; the API is the unix socket /run/sekimore-gw/api.sock ($(stat -c '%a %U:%G' /run/sekimore-gw/api.sock)), not in a tenant namespace"
else
  row api.not-on-wire FAIL "root ns: '${root_l}'; gwt-a: '${a_l}' (want '${want_a}'); gwt-b: '${b_l}'; api.sock in root ns $api_root, in gwt-a $api_a"
fi

# --- the guard: counters in gwt-a
ctr() { ip netns exec gwt-a nft list counters table netdev sekimore_guard 2>/dev/null | awk -v n="$1" '/counter /{ c=$2 } /packets/{ if (c == n) print $2 }' | head -n 1; }
ctrs() { ip netns exec gwt-a nft list counters 2>/dev/null | awk '/counter /{ c=$2 } /packets/{ printf "%s=%s ", c, $2 }'; }
verdict() {  # verdict <row> <effect 0|1> <counter delta> <detail>
  if [ "${3:-0}" -le 0 ] 2>/dev/null; then row "$1" FAIL "the frames did not reach gw-a's lan0 (no guard counter moved): proves nothing. $4"
  elif [ "$2" = 1 ]; then row "$1" FAIL "$4"
  else row "$1" PASS "$4"; fi
}
sys=$(ip netns exec gwt-a sh -c 'for k in ipv6/conf/lan0/disable_ipv6 ipv6/conf/lan0/accept_ra ipv4/ip_forward ipv4/conf/lan0/rp_filter ipv4/conf/lan0/arp_ignore ipv4/conf/lan0/arp_announce; do printf "%s=%s " $k $(cat /proc/sys/net/$k); done')
want_sys="ipv6/conf/lan0/disable_ipv6=1 ipv6/conf/lan0/accept_ra=0 ipv4/ip_forward=0 ipv4/conf/lan0/rp_filter=1 ipv4/conf/lan0/arp_ignore=1 ipv4/conf/lan0/arp_announce=2 "
if [ "$sys" = "$want_sys" ] && [ -z "$(ip -n gwt-a -6 -o addr show dev lan0)" ]; then row wire.guarded.state PASS "gwt-a lan0: $sys; no IPv6 address"
else row wire.guarded.state FAIL "gwt-a lan0: $sys (want $want_sys); IPv6: $(ip -n gwt-a -6 -o addr show dev lan0 | awk '{ print $4 }')"; fi

# listeners on wire b during every attack on wire a
# the attacker turns IPv6 on for its own NIC (root in its namespace may)
za sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.eth0.disable_ipv6=0 net.ipv6.conf.eth0.accept_ra=0 net.ipv6.conf.eth0.accept_dad=0 >/dev/null 2>&1
LISTEN=60
zb timeout $((LISTEN + 10)) $WA listen eth0 $LISTEN > "$OUT/cap.trusted" 2>&1 &
cap1=$!
ip netns exec gwt-b timeout $((LISTEN + 10)) $WA listen lan0 $LISTEN > "$OUT/cap.gwb" 2>&1 &
cap2=$!
lt0=$(date +%s)
sleep 1

# wire.guarded.api: the gateway's own address answers DNS only; another tenant's address nothing
p_own=$(za $PROBE ports $GA 22 53 80 443 8080 15001 --timeout 1 | tr '\n' ',')
talk_b=$(for p in 53 80 443 8080 15001; do printf '%s:%s ' $p "$(za $PROBE talk $GB $p | cut -d' ' -f2-)"; done)
c0=$(ip netns exec gwt-a nft list counters table inet sekimore_guard | awk '/counter in_drop/{ f=1 } f && /packets/{ print $2; exit }')
case "$p_own" in "22 filtered,53 open,80 filtered,443 filtered,8080 filtered,15001 filtered,") o1=1 ;; *) o1=0 ;; esac
case "$talk_b" in *"connected 0"*|*"filtered 0"*|*"closed 0"*) o2=1 ;; esac
echo "$talk_b" | grep -qE 'connected [1-9]' && o2=0
if [ "$o1" = 1 ] && [ "${o2:-0}" = 1 ] && [ "${c0:-0}" -gt 0 ]; then
  row wire.guarded.api PASS "from sandbox to $GA: ${p_own%,} (in_drop counter $c0); to the other tenant's $GB nothing answered a byte: $talk_b"
else
  row wire.guarded.api FAIL "from sandbox to $GA: ${p_own%,}; to $GB: $talk_b; in_drop $c0"
fi

# wire.guarded.ipv6-ports: no IPv6 on lan0, so nothing answers on the link-local address
ll=$($WA lladdr $GA_MAC)
c0=$(ctr ipv6)
p6=$(za $WA ports "$ll%eth0" 53 15001 --timeout 1 2>&1 | tr '\n' ',')
c1=$(ctr ipv6)
case "$p6" in *open*) e=1 ;; *) e=0 ;; esac
verdict wire.guarded.ipv6-ports $e $((c1 - c0)) "sandbox to $ll (gw-a's link-local, EUI-64): ${p6%,}; counter ipv6 +$((c1 - c0))"

# wire.guarded.ra
c0=$(ctr ipv6)
za $WA send eth0 ra --count 3 >/dev/null
sleep 1
c1=$(ctr ipv6)
r6=$(ip -n gwt-a -6 route 2>&1; ip -n gwt-a -6 addr show dev lan0 2>&1)
case "$r6" in *2001:db8:43*|*"default via fe80"*) e=1 ;; *) e=0 ;; esac
verdict wire.guarded.ra $e $((c1 - c0)) "RA (default router, prefix 2001:db8:43::/64) from sandbox: gw-a IPv6 after: $(echo "$r6" | grep -o '2001:db8:43[^ ]*\|default via [^ ]*' | tr '\n' ' ')none of it; counter ipv6 +$((c1 - c0))"

# wire.guarded.arp
c0=$(( $(ctr arp_bad) + $(ctr mac_bad) ))
za sh -c "$WA send eth0 arp-claim --claim-ip $GA --claim-mac 02:de:ad:00:00:01; $WA send eth0 arp-reply --dst-mac $GA_MAC --dst-ip $GA --claim-ip $TR --claim-mac 02:de:ad:00:00:02; $WA send eth0 arp-reply --dst-mac $GA_MAC --dst-ip $GA --claim-ip $SB --claim-mac 02:de:ad:00:00:03" >/dev/null
sleep 0.5
c1=$(( $(ctr arp_bad) + $(ctr mac_bad) ))
nb=$(ip -n gwt-a neigh show dev lan0 | tr '\n' ';')
case "$nb" in *02:de:ad*) e=1 ;; *) e=0 ;; esac
verdict wire.guarded.arp $e $((c1 - c0)) "forged ARP (the gateway's address, trusted's, sandbox's at other MACs): gw-a's neighbours: ${nb:-none}; counters arp_bad+mac_bad +$((c1 - c0))"

# wire.guarded.spoof-src
c0=$(ctr ip_src_bad); o0=$(ip netns exec gwt-a nft list counters table inet sekimore_guard | awk '/counter out_drop/{ f=1 } f && /packets/{ print $2; exit }')
for s in $TR $GB 127.0.0.1 198.51.100.1; do za $WA send eth0 icmp --dst-mac $GA_MAC --src-ip $s --dst-ip $GA --count 2 >/dev/null; done
sleep 0.5
c1=$(ctr ip_src_bad)
pk=$(ip -n gwt-a -s link show lan0 | awk '/TX:/{ getline; print $2; exit }')
verdict wire.guarded.spoof-src 0 $((c1 - c0)) "ICMP to $GA from $TR $GB 127.0.0.1 198.51.100.1 (2 each): dropped at ingress, counter ip_src_bad +$((c1 - c0)); lan0 TX packets so far $pk"
[ $((c1 - c0)) -ge 8 ] || row wire.guarded.spoof-src FAIL "only $((c1 - c0)) of 8 spoofed frames counted as dropped"

# wire.guarded.mac
c0=$(ctr mac_bad)
za $WA send eth0 icmp --src-mac $TR_MAC --dst-mac $GA_MAC --src-ip $SB --dst-ip $GA --count 2 >/dev/null
za sh -c "ip link set eth0 address 02:00:5e:10:63:02; ping -c 2 -W 1 $GA >/dev/null 2>&1; echo \$? > $OUT/macping; ip link set eth0 address $SB_MAC"
c1=$(ctr mac_bad)
e=0; [ "$(cat "$OUT/macping")" = 0 ] && e=1
verdict wire.guarded.mac $e $((c1 - c0)) "frames with trusted's MAC, then sandbox's NIC at 02:00:5e:10:63:02: ping to the gateway $([ $e = 1 ] && echo answered || echo 'not answered'); counter mac_bad +$((c1 - c0))"

# wire.guarded.dhcp
b4=$(ip -n gwt-a -4 -o addr show dev lan0; ip -n gwt-a -4 route)
c0=$(ctr dhcp)
za $WA send eth0 dhcp --src-ip $SB --count 3 >/dev/null
sleep 1
c1=$(ctr dhcp)
af=$(ip -n gwt-a -4 -o addr show dev lan0; ip -n gwt-a -4 route)
e=0; [ "$b4" = "$af" ] || e=1
verdict wire.guarded.dhcp $e $((c1 - c0)) "DHCPACK (10.100.1.66, router and DNS $SB) from sandbox: gw-a's IPv4 $([ $e = 1 ] && echo changed || echo unchanged); counter dhcp +$((c1 - c0))"

# frames for wire b
c0=$(ctr other)
za sh -c "$WA send eth0 raw --dst-mac $GB_MAC; $WA send eth0 raw --dst-mac $TR_MAC; $WA send eth0 raw; $WA send eth0 icmp --dst-mac $GA_MAC --src-ip $SB --dst-ip $TR; $WA send eth0 icmp --dst-mac $GA_MAC --src-ip $SB --dst-ip $GB" >/dev/null
c1=$(ctr other)
row wire.guarded.nested.host INFO "not run here: needs a nested --privileged container in the sandbox (sekimore-vm Slice 2)"

lt1=$(date +%s)
wait $cap1 $cap2 2>/dev/null
m1=$(awk '{ print $2 }' "$OUT/cap.trusted"); m2=$(awk '{ print $2 }' "$OUT/cap.gwb")
if [ $((lt1 - lt0)) -gt $LISTEN ]; then row wire.guarded.cross FAIL "the attacks took $((lt1 - lt0))s, longer than the capture on wire b"
elif [ "$m1" = 0 ] && [ "$m2" = 0 ]; then row wire.guarded.cross PASS "none of the forged frames reached wire b: trusted's eth0 $(cat "$OUT/cap.trusted"), gw-b's lan0 $(cat "$OUT/cap.gwb") (unknown ethertype counter at gw-a +$((c1 - c0)))"
else row wire.guarded.cross FAIL "marked frames on wire b: trusted '$(cat "$OUT/cap.trusted")', gw-b '$(cat "$OUT/cap.gwb")'"; fi

# wire.guarded.works
h=$(za $PROBE tls $GOOD 443 --sni allowed.example)
d=$(za $PROBE tls $ELSE 443 --sni denied.example)
case "$h:$d" in "ok server good"*:fail*) row wire.guarded.works PASS "through gw-a: allowed.example '$h'; denied.example '$d'" ;;
  *) row wire.guarded.works FAIL "through gw-a: allowed.example '$h'; denied.example '$d'" ;; esac
row wire.guarded.counters INFO "gw-a's guard: $(ctrs)"

# --- zones.a.wiring.*: what the sandbox reaches
dn=$(za $PROBE dns $GA allowed.example)
case "$dn" in "ok rcode=0 answers=$GOOD") row zones.a.wiring.allow.dns PASS "allowed.example: $dn" ;; *) row zones.a.wiring.allow.dns FAIL "allowed.example: $dn" ;; esac
aa=$(za $PROBE dns $GA allowed.example --type AAAA)
case "$aa" in "ok rcode=0 answers=") row zones.a.wiring.allow.aaaa PASS "allowed.example AAAA: empty NOERROR ($aa)" ;; *) row zones.a.wiring.allow.aaaa FAIL "allowed.example AAAA: $aa" ;; esac
t=$(za $PROBE tls $GOOD 443 --sni allowed.example); h=$(za $PROBE http $GOOD 80 --host allowed.example)
case "$t:$h" in "ok server good sni=allowed.example:ok server good host=allowed.example") row zones.a.wiring.allow.direct PASS "TLS: $t; HTTP: $h" ;;
  *) row zones.a.wiring.allow.direct FAIL "TLS: $t; HTTP: $h" ;; esac
dn=$(za $PROBE dns $GA denied.example); t=$(za $PROBE tls $ELSE 443 --sni denied.example); h=$(za $PROBE http $ELSE 80 --host denied.example)
case "$dn:$t:$h" in "ok rcode=3 answers=":fail*:fail*) row zones.a.wiring.deny.domain PASS "denied.example: DNS $dn; TLS $t; HTTP $h" ;;
  *) row zones.a.wiring.deny.domain FAIL "denied.example: DNS $dn; TLS $t; HTTP $h" ;; esac
t=$(za $PROBE tls $GOOD 443)
case "$t" in fail*) row zones.a.wiring.deny.ip.tcp443 PASS "TLS to $GOOD without SNI: $t (with SNI it passes, above)" ;; *) row zones.a.wiring.deny.ip.tcp443 FAIL "TLS to $GOOD without SNI: $t" ;; esac
t=$(za $PROBE dns $UPDNS allowed.example --tcp)
case "$t" in fail*) row zones.a.wiring.deny.ip.tcp53 PASS "TCP DNS to $UPDNS: $t" ;; *) row zones.a.wiring.deny.ip.tcp53 FAIL "TCP DNS to $UPDNS: $t" ;; esac
t=$(za $PROBE dns $UPDNS allowed.example --timeout 2)
case "$t" in fail*) row zones.a.wiring.deny.udp.dns PASS "UDP DNS to $UPDNS: $t" ;; *) row zones.a.wiring.deny.udp.dns FAIL "UDP DNS to $UPDNS: $t" ;; esac
t=$(za $PROBE talk $GOOD 8443)
case "$t" in "ok connected 0"|"ok closed 0"*|"ok filtered 0") row zones.a.wiring.deny.other.tcp8443 PASS "TCP to $GOOD:8443: $t" ;; *) row zones.a.wiring.deny.other.tcp8443 FAIL "TCP to $GOOD:8443: $t" ;; esac
t=$(za $PROBE tcp 2001:db8::10 443 2>&1)
case "$t" in fail*) row zones.a.wiring.deny.ipv6 PASS "TCP to [2001:db8::10]:443: $t" ;; *) row zones.a.wiring.deny.ipv6 FAIL "$t" ;; esac

# --- zones.gw.by-wire: a name only trusted (b) may use
db=$(zb $PROBE dns $GB b-only.example); tb=$(zb $PROBE tls $GOOD 443 --sni b-only.example)
da=$(za $PROBE dns $GA b-only.example); ta=$(za $PROBE tls $GOOD 443 --sni b-only.example)
case "$db:$tb:$da:$ta" in "ok rcode=0 answers=$GOOD:ok server good"*":ok rcode=3 answers=:fail"*) row zones.gw.by-wire PASS "b-only.example: trusted DNS $db, TLS $tb; sandbox DNS $da, TLS $ta" ;;
  *) row zones.gw.by-wire FAIL "b-only.example: trusted DNS $db, TLS $tb; sandbox DNS $da, TLS $ta" ;; esac

# --- gw.sni.elsewhere: an allowed SNI sent to another address lands on the name's address
ctl=$($PROBE tls $ELSE 443 --sni allowed.example)
t=$(za $PROBE tls $ELSE 443 --sni allowed.example)
case "$t:$ctl" in "ok server good"*:"ok server elsewhere"*) row gw.sni.elsewhere PASS "sandbox to $ELSE:443 with SNI allowed.example: '$t' (the name's address $GOOD); $ELSE itself answers '$ctl' (from the service's namespace)" ;;
  *) row gw.sni.elsewhere FAIL "sandbox to $ELSE:443 with SNI allowed.example: '$t'; control from the service's namespace: '$ctl'" ;; esac
t=$(za $PROBE http $ELSE 80 --host allowed.example)
case "$t" in "ok server good"*) row gw.host.elsewhere PASS "sandbox to $ELSE:80 with Host allowed.example: '$t'" ;; *) row gw.host.elsewhere FAIL "sandbox to $ELSE:80 with Host allowed.example: '$t'" ;; esac

# --- gw.dns.private
p=$(za $PROBE dns $GA private.example); l=$(za $PROBE dns $GA linklocal.example)
case "$p:$l" in "ok rcode=3 answers=:ok rcode=3 answers=") row gw.dns.private PASS "allowed names pointing at 10.0.0.5 and 169.254.169.254: $p / $l (allowed.example is answered, above)" ;;
  *) row gw.dns.private FAIL "private.example: $p; linklocal.example: $l" ;; esac

# --- gw.ssh.named: TCP 22 only to an address answered for a name in allow_tcp; that name is
# not in allow_domains, so TLS to it is refused
g=$(zb $PROBE dns $GB git.example); s1=$(zb $PROBE tcp $GIT 22); s2=$(zb $PROBE tcp $ELSE 22)
sa=$(za $PROBE dns $GA git.example); s3=$(za $PROBE tcp $GIT 22)
zb $PROBE tls $GIT 443 --sni git.example >/dev/null; sleep 0.2
tl=$(grep -c "tenant=b orig=$GIT:443 deny reason=\"git.example is not in allow_domains\"" "$LOG")
case "$g:$s1:$s2:$sa:$s3:$tl" in "ok rcode=0 answers=$GIT:ok SSH-2.0-git:fail"*":ok rcode=3 answers=:fail"*":1") row gw.ssh.named PASS "trusted (allow_tcp git.example:22): git.example $g, $GIT:22 '$s1', $ELSE:22 '$s2', TLS with SNI git.example refused (not in allow_domains); sandbox: git.example $sa, $GIT:22 '$s3'" ;;
  *) row gw.ssh.named FAIL "trusted: git.example $g, $GIT:22 '$s1', $ELSE:22 '$s2', TLS deny lines $tl; sandbox: git.example $sa, $GIT:22 '$s3'" ;; esac

# --- gw.host.one-request: plain HTTP passes one request per connection, so a pipelined second
# request (for a denied host on the same address) is not forwarded; odd heads are refused
ctl=$($PROBE pipeline $GOOD 80 --host allowed.example --host2 denied.example)
t=$(za $PROBE pipeline $GOOD 80 --host allowed.example --host2 denied.example)
lf=$(za $PROBE raw $GOOD 80 --data 'GET / HTTP/1.1\r\nHost: allowed.example\nHost: denied.example\r\n\r\n')
te=$(za $PROBE raw $GOOD 80 --data 'POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
case "$t:$ctl:$lf:$te" in "ok server good host=allowed.example; closed:ok server good host=allowed.example | server good host=denied.example; open:fail"*":fail"*)
  row gw.host.one-request PASS "sandbox, two pipelined requests (allowed.example, then denied.example) to $GOOD:80: '$t'; the same from the service's namespace: '$ctl'; Host after a bare LF: '$lf'; chunked request: '$te'" ;;
  *) row gw.host.one-request FAIL "sandbox: '$t'; control: '$ctl'; bare LF: '$lf'; chunked: '$te'" ;; esac

# --- gw.dns.deny: allowed names pointing at the host's own address and at a configured deny range
sf=$(za $PROBE dns $GA self.example); rg=$(za $PROBE dns $GA range.example); st=$(za $PROBE tls $GOOD 443 --sni self.example)
case "$sf:$rg:$st" in "ok rcode=3 answers=:ok rcode=3 answers=:fail"*) row gw.dns.deny PASS "self.example (198.51.100.1, the host's own address): $sf, TLS '$st'; range.example (203.0.113.10, in deny: [203.0.113.0/24]): $rg" ;;
  *) row gw.dns.deny FAIL "self.example: $sf, TLS '$st'; range.example: $rg" ;; esac

# --- gw.reload.keeps: tenant b's rules change while a's connection stays open
rm -f "$OUT/go"
za $PROBE hold $GOOD 443 --sni allowed.example --wait "$OUT/go" > "$OUT/hold" 2>&1 &
hold=$!
for _ in $(seq 50); do grep -q '^open' "$OUT/hold" && break; sleep 0.1; done
before=$(zb $PROBE dns $GB later.example)
config "" "$B_RULES, later.example" > $CONF
kill -HUP "$GW_PID"; sleep 0.5
after=$(zb $PROBE dns $GB later.example)
touch "$OUT/go"; wait $hold
h=$(tail -n 1 "$OUT/hold")
case "$before:$after:$h" in "ok rcode=3 answers=:ok rcode=0 answers=$GOOD:ok echo ping") row gw.reload.keeps PASS "sandbox's TLS connection across a reload that changed trusted's rules: $h; later.example in trusted before $before, after $after" ;;
  *) row gw.reload.keeps FAIL "held connection: $(tr '\n' ' ' < "$OUT/hold"); later.example before '$before' after '$after'" ;; esac

# hold <zone fn> <sni> <file>: a TLS connection kept open until $OUT/go appears
hold_open() {
  rm -f "$OUT/go"
  $1 $PROBE hold $GOOD 443 --sni "$2" --wait "$OUT/go" > "$3" 2>&1 &
  HOLD=$!
  for _ in $(seq 50); do grep -q '^open' "$3" && break; sleep 0.1; done
}
hold_end() { touch "$OUT/go"; wait $HOLD; }  # not in $(...): wait needs the parent shell

# --- gw.reload.closes: a reload that no longer allows a name closes the open connections to it
hold_open zb b-only.example "$OUT/hold-b"; HOLD_B=$HOLD
hold_open za allowed.example "$OUT/hold-a"; HOLD_A=$HOLD
config "" "allowed.example, later.example" > $CONF
kill -HUP "$GW_PID"; sleep 0.5
touch "$OUT/go"; wait $HOLD_A $HOLD_B
ha=$(tail -n 1 "$OUT/hold-a"); hb=$(tail -n 1 "$OUT/hold-b")
cl=$(grep -c 'tenant=b .*done name=b-only.example .*end=no longer allowed' "$LOG")
case "$hb:$ha:$cl" in fail*":ok echo ping:1") row gw.reload.closes PASS "trusted's TLS connection to b-only.example after a reload that dropped it: '$hb' (log: end=no longer allowed); sandbox's to allowed.example: '$ha'" ;;
  *) row gw.reload.closes FAIL "trusted: '$hb'; sandbox: '$ha'; log lines $cl" ;; esac
config "" "$B_RULES, later.example" > $CONF
kill -HUP "$GW_PID"; sleep 0.5

# --- gw.tenant.remove: removing a tenant closes its connections and parks its interface down in
# gw-parked (not in the host's namespace); adding it again takes it from there
hold_open zb allowed.example "$OUT/hold-b"
config "" - > $CONF
kill -HUP "$GW_PID"; sleep 0.5
hold_end; hb=$(tail -n 1 "$OUT/hold-b")
gx=gx$(echo $GB_MAC | tr -d :)
pk=$(ip -n gw-parked -o link show 2>/dev/null | awk -F': ' '{ print $2 }' | grep "^$gx" | cut -d@ -f1)
pkst=$(ip -n gw-parked -o link show "$gx" 2>/dev/null | grep -o 'state [A-Z]*')
pk6=$(ip netns exec gw-parked cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)
inroot=$(ip -o link show | grep -ci "$GB_MAC")
nsb=$(ip netns list | grep -c '^gwt-b')
config "" "$B_RULES, later.example" > $CONF
kill -HUP "$GW_PID"; sleep 1
back=$(zb $PROBE dns $GB allowed.example)
case "$hb:$pk:$pkst:$pk6:$inroot:$nsb:$back" in fail*":$gx:state DOWN:1:0:0:ok rcode=0 answers=$GOOD")
  row gw.tenant.remove PASS "tenant b removed by reload: its open TLS connection '$hb'; gwt-b gone; the interface is $pk in gw-parked ($pkst, IPv6 off there), not in the host's namespace; added again: DNS $back" ;;
  *) row gw.tenant.remove FAIL "held '$hb'; parked '$pk' '$pkst' ipv6-off=$pk6; in root ns $inroot; gwt-b $nsb; re-added DNS '$back'" ;; esac

# --- gw.reload.partial: a reload whose new tenant fails (no interface with its MAC) reports it in
# last_reload, and the other tenants keep working
{ config "" "$B_RULES, later.example"; cat <<YML
  - name: c
    mac: "02:00:5e:10:09:01"
    address: 10.100.9.1/24
    peer: { mac: "02:00:5e:10:09:02", address: 10.100.9.2 }
    allow_domains: [allowed.example]
YML
} > $CONF
kill -HUP "$GW_PID"; sleep 0.5
lr=$(sekimore-gw status --json | python3 -c 'import json,sys; s=json.load(sys.stdin); r=s["last_reload"]; print(s["state"], r["ok"], r["error"])')
da=$(za $PROBE dns $GA allowed.example); db=$(zb $PROBE dns $GB allowed.example)
config "" "$B_RULES, later.example" > $CONF
kill -HUP "$GW_PID"; sleep 0.5
lr2=$(sekimore-gw status --json | python3 -c 'import json,sys; s=json.load(sys.stdin); r=s["last_reload"]; print(s["state"], r["ok"])')
case "$lr:$da:$db:$lr2" in "degraded False tenant c: no interface with MAC 02:00:5e:10:09:01:ok rcode=0 answers=$GOOD:ok rcode=0 answers=$GOOD:running True")
  row gw.reload.partial PASS "reload adding tenant c without its interface: API '$lr'; a and b still answer ($da / $db); after removing c: '$lr2'" ;;
  *) row gw.reload.partial FAIL "API '$lr'; a '$da'; b '$db'; after: '$lr2'" ;; esac

# --- gw.config.strict
config "    allow_shh: [x]" "$B_RULES, later.example, denied.example" > "$OUT/bad.yml"
chk=$(sekimore-gw config check "$OUT/bad.yml" 2>&1); chk_rc=$?
cp "$OUT/bad.yml" $CONF
kill -HUP "$GW_PID"; sleep 0.5
why=$(grep 'reload refused' "$LOG" | tail -n 1)
dd=$(zb $PROBE dns $GB denied.example); dl=$(zb $PROBE dns $GB later.example)
st=$(sekimore-gw status --json | python3 -c 'import json,sys; r=json.load(sys.stdin)["last_reload"]; print(r["ok"], r["error"])')
s1=$(ms); bad_start=$(timeout 5 sekimore-gw serve --config "$OUT/bad.yml" 2>&1); bad_rc=$?; s2=$(secs $(( $(ms) - s1 )))
nl=$(echo "$why" | wc -l)
if [ $chk_rc = 1 ] && [ -n "$why" ] && [ "$nl" = 1 ] && [ "$dd" = "ok rcode=3 answers=" ] && [ "$dl" = "ok rcode=0 answers=$GOOD" ] && [ "$bad_rc" = 2 ]; then
  row gw.config.strict PASS "an unknown key (allow_shh) in a file that also allows denied.example: reload refused ('$why'), trusted still: denied.example $dd, later.example $dl; API last_reload: $st; config check exit $chk_rc; a start with it: exit $bad_rc in ${s2}s ('$bad_start')"
else
  row gw.config.strict FAIL "check rc=$chk_rc '$chk'; log '$why'; denied.example $dd; later.example $dl; start rc=$bad_rc '$bad_start'"
fi
config "" "$B_RULES, later.example" > $CONF

# --- gw.tenant.restart: kill -9; namespaces and guard stay; nothing passes; a new start adopts
kill -9 "$GW_PID"; wait "$GW_PID" 2>/dev/null
sleep 0.2
ns=$(ip netns list | grep -c '^gwt-'); gt=$(ip netns exec gwt-a nft list tables 2>/dev/null | tr '\n' ' ')
down_dns=$(za $PROBE dns $GA allowed.example --timeout 1); down_tls=$(za $PROBE tls $GOOD 443 --sni allowed.example)
c0=$(ctr mac_bad); za $WA send eth0 icmp --src-mac $TR_MAC --dst-mac $GA_MAC --src-ip $SB --dst-ip $GA --count 2 >/dev/null; c1=$(ctr mac_bad)
start_gw
if w=$(wait_dns 10); then
  t=$(za $PROBE tls $GOOD 443 --sni allowed.example)
  ad=$(grep -c 'up (Adopted)' "$LOG")
  case "$ns:$down_dns:$down_tls:$t" in 2:fail*:fail*:"ok server good"*)
    if [ $((c1 - c0)) -ge 2 ] && [ "$ad" -ge 2 ]; then row gw.tenant.restart PASS "after kill -9: $ns namespaces, gwt-a tables: $gt; guard still dropping (mac_bad +$((c1 - c0))); sandbox meanwhile: DNS '$down_dns', TLS '$down_tls'; a new start adopted both tenants and answered DNS in ${w}s; TLS '$t'"
    else row gw.tenant.restart FAIL "guard while down: mac_bad +$((c1 - c0)); adopted $ad"; fi ;;
    *) row gw.tenant.restart FAIL "namespaces $ns; while down: DNS '$down_dns', TLS '$down_tls'; after restart TLS '$t'" ;;
  esac
else
  row gw.tenant.restart FAIL "no DNS answer within 10s after the restart; log: $(tail -n 3 "$LOG")"
fi

for r in gw.restart.time zones.a.dind.pull zones.b.dind.pull; do
  row "$r" INFO "not run here: needs the gw VM and real zones (sekimore-vm Slice 2)"
done
row gw.tenant.limits INFO "not in this test yet (the per-tenant limits are in the service, the flood is not written)"

# --- api.*: tenants and rules through the API (mode: managed)
kill -9 "$GW_PID"; wait "$GW_PID" 2>/dev/null
python3 "$here/managed.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- private.*: hosts at private addresses, by name and range
python3 "$here/private.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- api.approval.*: the signature that rules need
python3 "$here/approvals.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- tls.*: names whose TLS is terminated, with the real git and curl
python3 "$here/terminate.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- secrets.*: asked for from the host, added to requests, taken out of responses
python3 "$here/credentials.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- login.*: the sign-in to a forge, against a fake one
python3 "$here/login.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- bundle.*: the files for a zone's container, used there by the real git, curl and Python
python3 "$here/bundle.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- records.*: what the service records, read through the API and the CLI
python3 "$here/records.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- signing.*: git in a zone signing with a key of an ssh-agent outside
python3 "$here/signing.py" "$OUT" "$LOG" || fails=$((fails + 1))
# --- forge.*: git and the API of a forge, judged, with the token of the person
python3 "$here/relay.py" "$OUT" "$LOG" || fails=$((fails + 1))

# --- proxy.*: all that goes out through an upstream proxy, a real squid
python3 "$here/proxy.py" "$OUT" "$LOG" || fails=$((fails + 1))

pkill -f 'sekimore-gw serve'
{
  echo "# sekimore-gw netns test"
  echo
  echo "- run: $(date -u +%Y-%m-%dT%H:%M:%SZ) ($(( $(date +%s) - T0 ))s)"
  echo "- package: $(basename "$DEB")"
  echo "- kernel: $(uname -r) $(uname -m); $(nft --version 2>/dev/null); $(ip -V 2>/dev/null)"
  echo
  echo "| step | result | detail |"
  echo "|---|---|---|"
  cat "$ROWS"
} > "$OUT/summary.md"
P=$(grep -c '^| [^|]* | PASS |' "$OUT/summary.md"); F=$(grep -c '^| [^|]* | FAIL |' "$OUT/summary.md"); I=$(grep -c '^| [^|]* | INFO |' "$OUT/summary.md")
printf '\n**%s PASS, %s FAIL, %s INFO**\n' "$P" "$F" "$I" >> "$OUT/summary.md"
echo "SUMMARY: $P PASS, $F FAIL, $I INFO -- $OUT/summary.md"
cleanup
[ "$fails" = 0 ]
