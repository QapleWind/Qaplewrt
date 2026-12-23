#!/usr/bin/env bash
set -euo pipefail

OPENWRT_DIR="${1:?Usage: prepare-openwrt.sh <openwrt_dir> [repo_dir] [target_device]}"
REPO_DIR="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
TARGET_DEVICE="${3:-qnap_301w}"

case "$TARGET_DEVICE" in
  qnap_301w)
    SUBTARGET="ipq807x"
    ;;
  jdcloud_re-ss-01)
    SUBTARGET="ipq60xx"
    ;;
  *)
    echo "ERROR: unsupported target_device: $TARGET_DEVICE (expected qnap_301w or jdcloud_re-ss-01)" >&2
    exit 1
    ;;
esac

SEED_FILE="${OPENWRT_DIR}/nss-setup/config-nss.seed"
OVERLAY_FILE="${REPO_DIR}/configs/${TARGET_DEVICE}_nss.overlay"
TARGET_CONFIG="${OPENWRT_DIR}/.config"

if [ ! -f "$SEED_FILE" ]; then
  echo "ERROR: missing seed file: $SEED_FILE" >&2
  exit 1
fi
if [ ! -f "$OVERLAY_FILE" ]; then
  echo "ERROR: missing overlay file: $OVERLAY_FILE" >&2
  exit 1
fi
if [ ! -x "${REPO_DIR}/files/usr/sbin/sdwan-engine" ]; then
  echo "ERROR: missing compiled binary: ${REPO_DIR}/files/usr/sbin/sdwan-engine" >&2
  exit 1
fi

cp "$SEED_FILE" "$TARGET_CONFIG"

# Strip ipq807x seed target lines when building a different subtarget (e.g. ipq60xx)
if [ "$TARGET_DEVICE" != "qnap_301w" ]; then
  sed -i.bak '/^CONFIG_TARGET_qualcommax_/d; /^# CONFIG_TARGET_qualcommax_/d' "$TARGET_CONFIG"
  rm -f "${TARGET_CONFIG}.bak"
fi

# Remove any symbols overridden in overlay before appending
while IFS= read -r line; do
  sym=""
  if [[ "$line" =~ ^#?[[:space:]]*(CONFIG_[A-Za-z0-9_+-]+)[[:space:]]+is[[:space:]]+not[[:space:]]+set ]]; then
    sym="${BASH_REMATCH[1]}"
  elif [[ "$line" =~ ^(CONFIG_[A-Za-z0-9_+-]+)= ]]; then
    sym="${BASH_REMATCH[1]}"
  fi
  if [ -n "$sym" ]; then
    sed -i.bak "/^${sym}=/d; /^# ${sym} is not set/d" "$TARGET_CONFIG"
  fi
done < "$OVERLAY_FILE"
rm -f "${TARGET_CONFIG}.bak"

{
  echo ""
  echo "# --- QapleWrt Overlay (${TARGET_DEVICE}) ---"
  cat "$OVERLAY_FILE"
} >> "$TARGET_CONFIG"

rm -rf "${OPENWRT_DIR}/files"
mkdir -p "${OPENWRT_DIR}/files"
cp -a "${REPO_DIR}/files/." "${OPENWRT_DIR}/files/"

if [ "$TARGET_DEVICE" = "jdcloud_re-ss-01" ]; then
  rm -f "${OPENWRT_DIR}/files/etc/fw_env.config"
  if [ -f "${OPENWRT_DIR}/files/etc/sysupgrade.conf" ]; then
    sed -i.bak '/^\/etc\/fw_env\.config$/d' "${OPENWRT_DIR}/files/etc/sysupgrade.conf"
    rm -f "${OPENWRT_DIR}/files/etc/sysupgrade.conf.bak"
  fi
  cat <<'EOF' > "${OPENWRT_DIR}/files/etc/banner"
  ___              _     __        __   _
 / _ \  __ _ _ __ | | ___\ \      / /__| |_
| | | |/ _` | '_ \| |/ _ \ \ /\ / / '__| __|
| |_| | (_| | |_) | |  __/\ V  V /| |  | |_
 \__\_\\__,_| .__/|_|\___| \_/\_/ |_|   \__|
            |_|  JDCloud RE-SS-01 (Arthur) | NSS HA Backup + OOB Hub
 -------------------------------------------------------------------
  QapleWrt (OpenWrt NSS + Unified SD-WAN Engine)
  U-Boot Rescue: http://192.168.1.1/ (6MiB factory-hlos6m.bin)
 -------------------------------------------------------------------
EOF
fi

chmod 755 \
  "${OPENWRT_DIR}/files/usr/sbin/sdwan-engine" \
  "${OPENWRT_DIR}/files/etc/init.d/sdwan-unified" \
  "${OPENWRT_DIR}/files/etc/init.d/sdwan-unified-boot" \
  "${OPENWRT_DIR}/files/etc/hotplug.d/iface/95-sdwan-unified" \
  "${OPENWRT_DIR}/files/etc/uci-defaults/99-qaplewrt-defaults" \
  "${OPENWRT_DIR}/files/etc/init.d/v6map" \
  "${OPENWRT_DIR}/files/etc/hotplug.d/iface/96-v6map" \
  "${OPENWRT_DIR}/files/usr/libexec/v6map/v6map" \
  "${OPENWRT_DIR}/files/usr/libexec/rpcd/luci.v6map"

make -C "$OPENWRT_DIR" defconfig

# Assert critical symbols survived make defconfig
assert_symbol() {
  local sym="$1"
  if ! grep -q "^${sym}=y$" "$TARGET_CONFIG"; then
    echo "ERROR: required symbol ${sym}=y missing after defconfig!" >&2
    grep -E "^#?[[:space:]]*${sym}([= ]|$)" "$TARGET_CONFIG" >&2 || true
    exit 1
  fi
}

assert_symbol "CONFIG_TARGET_qualcommax_${SUBTARGET}_DEVICE_${TARGET_DEVICE}"
assert_symbol "CONFIG_PACKAGE_keepalived"
assert_symbol "CONFIG_PACKAGE_iputils-arping"
if [ "$TARGET_DEVICE" = "jdcloud_re-ss-01" ]; then
  assert_symbol "CONFIG_PACKAGE_picocom"
  assert_symbol "CONFIG_PACKAGE_ath11k-firmware-ipq6018"
  for forbidden in CONFIG_ATH11K_NSS_MESH_SUPPORT CONFIG_PACKAGE_kmod-qca-nss-drv-wifi-meshmgr; do
    if grep -q "^${forbidden}=y$" "$TARGET_CONFIG"; then
      echo "ERROR: forbidden symbol ${forbidden}=y remained enabled after defconfig!" >&2
      exit 1
    fi
  done
fi

echo "Prepared QapleWrt (${TARGET_DEVICE}) .config and files/ successfully."
