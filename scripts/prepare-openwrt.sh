#!/usr/bin/env bash
set -euo pipefail

OPENWRT_DIR="${1:?Usage: prepare-openwrt.sh <openwrt_dir> [repo_dir]}"
REPO_DIR="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

SEED_FILE="${OPENWRT_DIR}/nss-setup/config-nss.seed"
OVERLAY_FILE="${REPO_DIR}/configs/qnap_301w_nss.overlay"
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
  echo "# --- QapleWrt Overlay ---"
  cat "$OVERLAY_FILE"
} >> "$TARGET_CONFIG"

rm -rf "${OPENWRT_DIR}/files"
mkdir -p "${OPENWRT_DIR}/files"
cp -a "${REPO_DIR}/files/." "${OPENWRT_DIR}/files/"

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
echo "Prepared QapleWrt .config and files/ successfully."
