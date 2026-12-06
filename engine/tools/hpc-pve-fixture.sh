#!/bin/sh
set -eu
for n in 901 902 903; do
    test -d "/sys/class/net/vmbr$n/bridge"
    case "$n" in
        901) ns=homelab-lan-probe; host=lablan901; peer=probe901 ;;
        *) ns=homelab-wan$n; host=labwan$n; peer=peer$n ;;
    esac
    if ! ip netns list | cut -d ' ' -f1 | grep -Fxq "$ns"; then
        ip netns add "$ns"
        ip link add "$host" type veth peer name "$peer" netns "$ns"
        ip link set "$host" master "vmbr$n"
    fi
    test "$(basename "$(readlink "/sys/class/net/$host/master")")" = "vmbr$n"
    ip link set "$host" up
    ip -n "$ns" link set "$peer" up
    ip -n "$ns" link set lo up
    if [ "$n" = 901 ]; then
        for addr in 250 251; do ip -n "$ns" addr replace "192.168.1.$addr/24" dev "$peer"; done
        ip -n "$ns" route replace 198.19.0.0/24 via 192.168.1.1
    else
        octet=$((n - 900))
        ip -n "$ns" addr replace "198.18.$octet.1/24" dev "$peer"
        for addr in 11 12 "$((19 + octet))"; do
            ip -n "$ns" addr replace "198.19.0.$addr/32" dev lo
        done
    fi
done
