#!/bin/sh
# Protocol dwsplit.hpc-isolated-entry/v1alpha1.
# Canonical dwsplit side of the unified experiment. Not an install hook.
# $1 reviewed package copy, $2 private runtime, $3 action.
set -u
[ "$#" = 3 ] || exit 64
case " $(cat /proc/cmdline 2>/dev/null) " in *' hpc.isolated_vm=1 '*) ;; *) exit 65;; esac
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] || exit 65
[ "$(readlink /proc/self/fd/3)" = "$2/coordinator.lock" ] || exit 65
# The new open must conflict with the inherited coordinator lock. FD 3 shares
# the parent's open file description; do not unlock it in this child.
flock -n "$2/coordinator.lock" true 2>/dev/null && exit 65
flock -n 3 || exit 65

. "$1/root/etc/init.d/dwsplit"
DATA_DIR="$2/legacy/data"
STATUS_FILE="$2/legacy/status.json"
EMERGENCY_FILE="$2/legacy/emergency"
ROUTE_LOCK="$2/legacy/routes.lock"
OWNED_FILE="$2/legacy/owned"
SNAPSHOT_DIR="$2/legacy/snapshots"
mkdir -p "$DATA_DIR" "$SNAPSHOT_DIR"

# Only OpenWrt platform reads/registration are fixture shims. The original
# nft_setup/load_sets/start/stop/routes/emergency functions execute unchanged.
cfg() {
 ENABLED=1; IF_CT=wan_fixture; IF_CU=wan_fixture; IF_CMCC=; IF_OTHER=
 IF_DEF=wan_fixture; IF_PROXY=; AUTO_UPDATE=0
 [ "$(cat "$DATA_DIR/../proxy" 2>/dev/null)" = on ] && IF_PROXY=wg-demo-us2
 IF_EMERGENCY=backup_fixture; EMG_PING=203.0.113.250; EMG_CHECK=30
 return 0
}
ubus() {
 [ "$1" = call ] && [ "$3" = status ] || return 1
 case "$2" in
  network.interface.wan_fixture)
   if [ -f "$DATA_DIR/../wan-down" ]; then
    printf '%s\n' '{"up":false,"l3_device":"wan-demo","gateway":"10.112.1.2","address":"10.112.1.1"}'
   else
    printf '%s\n' '{"up":true,"l3_device":"wan-demo","gateway":"10.112.1.2","address":"10.112.1.1"}'
   fi ;;
  network.interface.backup_fixture) printf '%s\n' '{"up":true,"l3_device":"wg-demo-us2","gateway":"-","address":"10.111.2.1"}' ;;
  *) return 1 ;;
 esac
}
jsonfilter() {
 [ "$1" = -s ] && [ "$3" = -e ] || return 1
 case "$2" in
  *'"l3_device":"wan-demo"'*) fixture_dev=wan-demo; fixture_gw=10.112.1.2; fixture_addr=10.112.1.1 ;;
  *'"l3_device":"wg-demo-us2"'*) fixture_dev=wg-demo-us2; fixture_gw=-; fixture_addr=10.111.2.1 ;;
  *) return 1 ;;
 esac
 case "$4" in
  '@.up') case "$2" in *'"up":false'*) echo false;; *) echo true;; esac ;;
  '@.l3_device') echo "$fixture_dev" ;;
  '@.route[@.target="0.0.0.0"].nexthop') [ "$fixture_gw" = - ] || echo "$fixture_gw" ;;
  '@["ipv4-address"][0].address') echo "$fixture_addr" ;;
  *) return 1 ;;
 esac
}
log() { printf '%s\n' "$*" >> "$DATA_DIR/../events.log"; }
cron_setup() { :; }
cron_restart() { :; }
procd_open_instance() { log "registration-only instance:$1"; }
procd_set_param() { :; }
procd_close_instance() { :; }
# Never touch VM-global crontabs from the original stop function.
sed() {
 case "$*" in *'/etc/crontabs/root'*) return 0;; *) command sed "$@";; esac
}
wget() { return 65; }
curl() { return 65; }
probe_ping() { return 65; }

case "$3" in
 start)
  [ -s "$DATA_DIR/chinanet.list" ] || exit 65
  start_service ;;
 stop) stop_service ;;
 refresh) refresh_routes wan_fixture ifupdate ;;
 ifdown) touch "$DATA_DIR/../wan-down"; refresh_routes wan_fixture ifdown ;;
 ifup) rm -f "$DATA_DIR/../wan-down"; refresh_routes wan_fixture ifup ;;
 reloadsets) reloadsets ;;
 proxy-on|proxy-off)
  case "$3" in proxy-on) echo on;; *) echo off;; esac > "$DATA_DIR/../proxy"
  cfg; FORCE_REFRESH=1; setup_routes; write_status 'unified proxy selection' ;;
 emergency) cfg; emergency_apply ;;
 restore) cfg; emergency_restore ;;
 watch-once)
  cfg
  if [ -f "$EMERGENCY_FILE" ]; then
   emergency_routes_match || emergency_apply
  else
   if ! route_matches 101 "$IF_CT" || ! route_matches 102 "$IF_CU" ||
      ! route_matches 103 "$IF_CMCC" || ! route_matches 104 "$IF_OTHER" ||
      ! route_matches 100 "$IF_DEF"; then setup_routes; fi
  fi ;;
 *) exit 64 ;;
esac
