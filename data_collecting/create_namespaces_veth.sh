#!/usr/bin/env bash
# =============================================================================
# create_namespaces_veth.sh  —  veth+NAT-based namespace setup
# =============================================================================
#
# Creates two network namespaces for the Netquartz measurement campaign:
#
#   ns_ipv4only  — IPv4 traffic only; IPv6 disabled via sysctl
#   ns_ipv6only  — IPv6 traffic only; no IPv4 address or route
#
# APPROACH: veth pairs + NAT (iptables/ip6tables MASQUERADE)
# ──────────────────────────────────────────────────────────
# Each namespace is connected to the host via a veth pair.  The host NATs
# outbound traffic from each namespace through its real NIC.  This works on
# any machine — bare-metal, home server, or cloud/rented VM — because only
# the host's own MAC/IP ever touches the physical (or virtual) wire.
#
#   [ ns_ipv4only ] ── veth_v4n ↔ veth_v4h (host) ──┐
#                                                      ├── NAT ── PARENT_IFACE ── internet
#   [ ns_ipv6only ] ── veth_v6n ↔ veth_v6h (host) ──┘
#
# The host acts as a router for the namespaces.  ip_forward (v4) and
# conf.all.forwarding (v6) are enabled on the host.  MASQUERADE rules
# in iptables / ip6tables handle the NAT.
#
# Private addressing used on the veth links (never touches the wire):
#   IPv4 link subnet : 10.10.4.0/30   host .1 — namespace .2
#   IPv6 link subnet : fd00:10:6::/64  host ::1 — namespace ::2
#
# WHAT YOU NEED TO PROVIDE (the CONFIG variables below):
#   PARENT_IFACE  — the NIC that has internet access (from `ip a`)
#
# IPv6 is optional.  If your machine has no global IPv6, leave HAVE_IPV6=0;
# ns_ipv6only will be created but will have no internet egress.
#
# IDEMPOTENCY
#   Re-running tears down existing namespaces, veth pairs, NAT rules, and
#   sysctl settings before recreating everything from scratch.
#
# TEARDOWN (manual)
#   ip netns del ns_ipv4only
#   ip netns del ns_ipv6only
#   ip link del veth_v4h          # peer veth_v4n deleted automatically
#   ip link del veth_v6h          # peer veth_v6n deleted automatically
#   iptables  -t nat -D POSTROUTING -s 10.10.4.0/30 -o <PARENT_IFACE> -j MASQUERADE
#   ip6tables -t nat -D POSTROUTING -s fd00:10:6::/64 -o <PARENT_IFACE> -j MASQUERADE
#   rm -rf /etc/netns/ns_ipv4only /etc/netns/ns_ipv6only
#
# USAGE
#   sudo bash create_namespaces_veth.sh
# =============================================================================

set -euo pipefail

# =============================================================================
# CONFIGURATION — fill these in before running
# =============================================================================

# Your physical (or virtual) network interface — the one with internet access.
# Run `ip a` and look for the interface that has your public / routable IP.
PARENT_IFACE="ens5"

# Set to 1 if your machine has a global IPv6 address and you want ns_ipv6only
# to have real IPv6 internet access.  Set to 0 to skip IPv6 NAT entirely
# (ns_ipv6only will still be created but will have no egress).
HAVE_IPV6=1

# =============================================================================
# Private addressing for the veth links — change only if these clash with
# something already on your host.
# =============================================================================
V4_HOST_ADDR="10.10.4.1/30"      # host side of the IPv4 veth pair
V4_NS_ADDR="10.10.4.2/30"        # namespace side
V4_HOST_IP="10.10.4.1"           # plain IP (no prefix) used as default-GW

V6_HOST_ADDR="fd00:10:6::1/64"   # host side of the IPv6 veth pair
V6_NS_ADDR="fd00:10:6::2/64"     # namespace side
V6_HOST_IP="fd00:10:6::1"        # plain IP used as default-GW

# =============================================================================
# Internal names — don't change these
# =============================================================================
V4_NS="ns_ipv4only"
V6_NS="ns_ipv6only"
V4_VETH_HOST="veth_v4h"
V4_VETH_NS="veth_v4n"
V6_VETH_HOST="veth_v6h"
V6_VETH_NS="veth_v6n"

# =============================================================================
# Helpers
# =============================================================================
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BOLD='\033[1m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
die()   { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }
hdr()   { echo; echo -e "${BOLD}── $* ──${NC}"; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo bash $0"

# =============================================================================
# Validate configuration
# =============================================================================
hdr "Validating configuration"

[[ -n "$PARENT_IFACE" ]] || die \
    "PARENT_IFACE is not set.\n\nRun 'ip a' and set PARENT_IFACE to the interface with your internet connection\n(e.g. eth0, ens3, enp3s0)."

ip link show "$PARENT_IFACE" &>/dev/null || die \
    "Interface '$PARENT_IFACE' does not exist on this machine.\nRun 'ip a' to see available interfaces."

for bin in ip sysctl iptables; do
    command -v "$bin" &>/dev/null || die "'$bin' not found — install iproute2 and iptables."
done

if [[ $HAVE_IPV6 -eq 1 ]]; then
    command -v ip6tables &>/dev/null || die "'ip6tables' not found — install iptables."
fi

info "Parent interface  : $PARENT_IFACE"
info "IPv4 veth subnet  : ${V4_HOST_ADDR%/*}/30  (host ${V4_HOST_IP}, ns ${V4_NS_ADDR%/*})"
if [[ $HAVE_IPV6 -eq 1 ]]; then
    info "IPv6 veth subnet  : fd00:10:6::/64  (host ${V6_HOST_IP}, ns ${V6_NS_ADDR%/*})"
else
    warn "HAVE_IPV6=0 — ns_ipv6only will have no internet egress"
fi

# =============================================================================
# Teardown helper
# =============================================================================
teardown_ns() {
    local ns="$1"
    if ip netns list 2>/dev/null | grep -q "^${ns}\b"; then
        info "Removing existing namespace: $ns"
        ip netns del "$ns"
        # veth peer inside the namespace is deleted automatically;
        # host-side peer may linger if the namespace was deleted externally.
    fi
}

teardown_veth() {
    local iface="$1"
    if ip link show "$iface" &>/dev/null; then
        info "Removing existing veth: $iface"
        ip link del "$iface"
    fi
}

remove_nat4() {
    # Remove any existing MASQUERADE rule for our v4 subnet (idempotent)
    local subnet="$1" iface="$2"
    if iptables -t nat -C POSTROUTING -s "$subnet" -o "$iface" -j MASQUERADE 2>/dev/null; then
        iptables -t nat -D POSTROUTING -s "$subnet" -o "$iface" -j MASQUERADE
        info "Removed stale iptables MASQUERADE rule for $subnet"
    fi
}

remove_nat6() {
    local subnet="$1" iface="$2"
    if ip6tables -t nat -C POSTROUTING -s "$subnet" -o "$iface" -j MASQUERADE 2>/dev/null; then
        ip6tables -t nat -D POSTROUTING -s "$subnet" -o "$iface" -j MASQUERADE
        info "Removed stale ip6tables MASQUERADE rule for $subnet"
    fi
}

# =============================================================================
# Teardown existing state
# =============================================================================
hdr "Tearing down existing state (if any)"

teardown_ns  "$V4_NS"
teardown_ns  "$V6_NS"
teardown_veth "$V4_VETH_HOST"   # also removes peer if it somehow survived
teardown_veth "$V6_VETH_HOST"
remove_nat4 "10.10.4.0/30"   "$PARENT_IFACE"
[[ $HAVE_IPV6 -eq 1 ]] && remove_nat6 "fd00:10:6::/64" "$PARENT_IFACE" || true

# =============================================================================
# Host: enable forwarding
# =============================================================================
hdr "Enabling IP forwarding on host"

sysctl -w net.ipv4.ip_forward=1 >/dev/null
info "net.ipv4.ip_forward = 1"

if [[ $HAVE_IPV6 -eq 1 ]]; then
    sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
    info "net.ipv6.conf.all.forwarding = 1"
fi

# =============================================================================
# ns_ipv4only
# =============================================================================
hdr "Creating $V4_NS (IPv4 only, NAT via $PARENT_IFACE)"

ip netns add "$V4_NS"
info "Namespace $V4_NS created"

# veth pair: host side keeps internet access; namespace side goes inside
ip link add "$V4_VETH_HOST" type veth peer name "$V4_VETH_NS"
ip link set "$V4_VETH_NS" netns "$V4_NS"
info "veth pair created: host=$V4_VETH_HOST  ns=$V4_VETH_NS"

# Configure host side
ip addr add "$V4_HOST_ADDR" dev "$V4_VETH_HOST"
ip link set "$V4_VETH_HOST" up

# Configure namespace side
ip netns exec "$V4_NS" ip addr add "$V4_NS_ADDR" dev "$V4_VETH_NS"
ip netns exec "$V4_NS" ip link set "$V4_VETH_NS" up
ip netns exec "$V4_NS" ip link set lo up
ip netns exec "$V4_NS" ip route add default via "$V4_HOST_IP" dev "$V4_VETH_NS"
info "IPv4: $V4_NS_ADDR assigned, default route via $V4_HOST_IP"

# Disable IPv6 completely inside the namespace
ip netns exec "$V4_NS" sysctl -w net.ipv6.conf.all.disable_ipv6=1      >/dev/null
ip netns exec "$V4_NS" sysctl -w net.ipv6.conf.default.disable_ipv6=1  >/dev/null
ip netns exec "$V4_NS" sysctl -w "net.ipv6.conf.${V4_VETH_NS}.disable_ipv6=1" >/dev/null
ip netns exec "$V4_NS" sysctl -w net.ipv6.conf.lo.disable_ipv6=1        >/dev/null
info "IPv6 disabled inside $V4_NS"

# NAT: masquerade traffic leaving through the real NIC
iptables -t nat -A POSTROUTING -s "10.10.4.0/30" -o "$PARENT_IFACE" -j MASQUERADE
info "iptables MASQUERADE rule added (src 10.10.4.0/30 → $PARENT_IFACE)"

# DNS: point to IPv4-capable public resolvers
# (host's /etc/resolv.conf often points to 127.0.0.53 which is unreachable here)
mkdir -p /etc/netns/"$V4_NS"
cat > /etc/netns/"$V4_NS"/resolv.conf << 'EOF'
# IPv4-only public resolvers (Cloudflare + Google)
nameserver 1.1.1.1
nameserver 8.8.8.8
EOF
info "DNS configured for $V4_NS (1.1.1.1, 8.8.8.8)"

echo
info "Route table inside $V4_NS:"
ip netns exec "$V4_NS" ip route show | sed 's/^/    /'
info "IPv6 routes (must be empty):"
ip netns exec "$V4_NS" ip -6 route show 2>/dev/null | sed 's/^/    /' || true

# =============================================================================
# ns_ipv6only
# =============================================================================
hdr "Creating $V6_NS (IPv6 only, NAT via $PARENT_IFACE)"

ip netns add "$V6_NS"
info "Namespace $V6_NS created"

ip link add "$V6_VETH_HOST" type veth peer name "$V6_VETH_NS"
ip link set "$V6_VETH_NS" netns "$V6_NS"
info "veth pair created: host=$V6_VETH_HOST  ns=$V6_VETH_NS"

# Configure host side (IPv6 only on this veth)
ip -6 addr add "$V6_HOST_ADDR" dev "$V6_VETH_HOST"
ip link set "$V6_VETH_HOST" up

# Configure namespace side
ip netns exec "$V6_NS" ip link set "$V6_VETH_NS" up
ip netns exec "$V6_NS" ip link set lo up

if [[ $HAVE_IPV6 -eq 1 ]]; then
    ip netns exec "$V6_NS" ip -6 addr add "$V6_NS_ADDR" dev "$V6_VETH_NS"
    ip netns exec "$V6_NS" ip -6 route add default via "$V6_HOST_IP" dev "$V6_VETH_NS"
    info "IPv6: $V6_NS_ADDR assigned, default route via $V6_HOST_IP"

    # NAT6: masquerade IPv6 traffic leaving through the real NIC
    ip6tables -t nat -A POSTROUTING -s "fd00:10:6::/64" -o "$PARENT_IFACE" -j MASQUERADE
    info "ip6tables MASQUERADE rule added (src fd00:10:6::/64 → $PARENT_IFACE)"
else
    warn "No IPv6 NAT configured — $V6_NS has no internet egress"
fi

# Deliberately assign NO IPv4 address and add NO IPv4 route.
# The absence of configuration is the enforcement.

# DNS: point to IPv6-capable public resolvers
mkdir -p /etc/netns/"$V6_NS"
cat > /etc/netns/"$V6_NS"/resolv.conf << 'EOF'
# IPv6-only public resolvers (Cloudflare + Google)
nameserver 2606:4700:4700::1111
nameserver 2001:4860:4860::8888
EOF
info "DNS configured for $V6_NS (2606:4700:4700::1111, 2001:4860:4860::8888)"

echo
info "IPv4 routes inside $V6_NS (must be empty):"
ip netns exec "$V6_NS" ip route show 2>/dev/null | sed 's/^/    /' || true
info "IPv6 routes inside $V6_NS:"
ip netns exec "$V6_NS" ip -6 route show 2>/dev/null | sed 's/^/    /' || true

# =============================================================================
# Connectivity smoke tests
# =============================================================================
hdr "DNS validation"

info "Testing DNS resolution inside $V4_NS..."
if ip netns exec "$V4_NS" bash -c "getent hosts google.com" &>/dev/null; then
    info "  ✓  DNS works inside $V4_NS"
else
    warn "  ✗  DNS FAILED inside $V4_NS — check /etc/netns/$V4_NS/resolv.conf and NAT rule"
fi

info "Testing DNS resolution inside $V6_NS..."
if ip netns exec "$V6_NS" bash -c "getent hosts google.com" &>/dev/null; then
    info "  ✓  DNS works inside $V6_NS"
else
    warn "  ✗  DNS FAILED inside $V6_NS — check /etc/netns/$V6_NS/resolv.conf and NAT rule"
fi

hdr "Connectivity validation"

smoke() {
    # smoke <ns> <host> <port> <label>
    local ns="$1" host="$2" port="$3" label="$4"
    if ip netns exec "$ns" \
           bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then
        info "  ✓  $ns → $host:$port  ($label)"
        return 0
    else
        warn "  ✗  $ns → $host:$port  ($label) — not reachable"
        return 1
    fi
}

V4_OK=0; V6_OK=0; V4_NO_V6_OK=0; V6_NO_V4_OK=0

# Positive: IPv4 from IPv4 namespace
smoke "$V4_NS" "8.8.8.8" 53 "IPv4 DNS reachable" && V4_OK=1 || true

# Positive: IPv6 from IPv6 namespace
if [[ $HAVE_IPV6 -eq 1 ]]; then
    smoke "$V6_NS" "2001:4860:4860::8888" 53 "IPv6 DNS reachable" && V6_OK=1 || true
fi

# Negative: IPv6 must NOT work from IPv4 namespace
if ! ip netns exec "$V4_NS" bash -c "exec 3<>/dev/tcp/2001:4860:4860::8888/53" 2>/dev/null; then
    info "  ✓  $V4_NS cannot reach IPv6 (correct)"
    V4_NO_V6_OK=1
else
    warn "  ✗  $V4_NS CAN reach IPv6 — sysctl disable_ipv6 may not have applied"
fi

# Negative: IPv4 must NOT work from IPv6 namespace
if ! ip netns exec "$V6_NS" bash -c "exec 3<>/dev/tcp/8.8.8.8/53" 2>/dev/null; then
    info "  ✓  $V6_NS cannot reach IPv4 (correct)"
    V6_NO_V4_OK=1
else
    warn "  ✗  $V6_NS CAN reach IPv4 — an IPv4 address or route is present"
fi

# =============================================================================
# Summary
# =============================================================================
hdr "Summary"
echo
printf "  %-30s  %s\n"  "Check"  "Result"
printf "  %-30s  %s\n"  "------------------------------"  "------"
printf "  %-30s  %s\n"  "$V4_NS IPv4 internet"      "$([[ $V4_OK       -eq 1 ]] && echo '✓ OK' || echo '✗ FAIL — check iptables MASQUERADE and ip_forward')"
printf "  %-30s  %s\n"  "$V4_NS IPv6 blocked"       "$([[ $V4_NO_V6_OK -eq 1 ]] && echo '✓ OK' || echo '✗ FAIL')"
printf "  %-30s  %s\n"  "$V6_NS IPv6 internet"      "$([[ $V6_OK       -eq 1 ]] && echo '✓ OK' || echo "$( [[ $HAVE_IPV6 -eq 0 ]] && echo '— skipped (HAVE_IPV6=0)' || echo '✗ FAIL — check ip6tables MASQUERADE and ipv6.forwarding')")"
printf "  %-30s  %s\n"  "$V6_NS IPv4 blocked"       "$([[ $V6_NO_V4_OK -eq 1 ]] && echo '✓ OK' || echo '✗ FAIL')"
echo
echo "  Campaign usage:"
echo "    ip netns exec $V4_NS  python3 start_collect.py ..."
echo "    ip netns exec $V6_NS  python3 start_collect.py ..."
echo "    run_rotated_campaign.py will handle this if \$V4_NS and \$V6_NS are in the config."
echo
echo "  Teardown:"
echo "    ip netns del $V4_NS"
echo "    ip netns del $V6_NS"
echo "    ip link del $V4_VETH_HOST"
echo "    ip link del $V6_VETH_HOST"
echo "    iptables  -t nat -D POSTROUTING -s 10.10.4.0/30 -o $PARENT_IFACE -j MASQUERADE"
echo "    ip6tables -t nat -D POSTROUTING -s fd00:10:6::/64 -o $PARENT_IFACE -j MASQUERADE"
echo "    rm -rf /etc/netns/$V4_NS /etc/netns/$V6_NS"
echo