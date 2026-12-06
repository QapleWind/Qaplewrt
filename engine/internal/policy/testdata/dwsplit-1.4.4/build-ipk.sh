#!/bin/sh
# dwsplit 一键构建 .ipk（opkg 格式，OpenWrt/ImmortalWrt 24 以下稳定版用）——双包
# 用法：在本目录（含 root/ luci/ scripts/）执行  ./build-ipk.sh
# 产物：
#   dwsplit_<版本>_<架构>.ipk        核心包
#   luci-app-dwsplit_<版本>_all.ipk  LuCI 界面包（DEPENDS: dwsplit，纯 JS 用 all）
#
# .ipk 外层是一个 tar.gz，里面三个成员：
#   debian-binary    纯文本 "2.0"，格式版本号
#   data.tar.gz      要安装到系统的文件树（按 / 开头的相对路径布局）
#   control.tar.gz   包元数据（control 文件）+ 安装脚本（postinst 等）+ 配置文件清单（conffiles）

set -e

PKG_VER="1.4.4"
PKG_ARCH="all"   # 核心仅含 shell 脚本，架构无关
PKG_DESC="Carrier-based (CT/CU/CMCC) destination policy routing with LuCI UI"

cd "$(dirname "$0")"
[ -d root ] && [ -d luci ] && [ -f scripts/.post-install ] || { echo "错误：需要 root/、luci/ 和 scripts/.post-install（隐藏文件必须保留）"; exit 1; }

build_ipk() { # $1=pkgname $2=arch $3=filesdir $4=depends $5=section $6=postinst(0/1) $7=conffiles(0/1)
	local pkg="$1" arch="$2" dir="$3" deps="$4" sec="$5" post="$6" conf="$7"
	local work out
	work=$(mktemp -d)
	mkdir -p "$work/data" "$work/control"
	cp -r "$dir/"* "$work/data/"

	# 可执行文件固定 0755（核心包有这些；界面包没有则忽略）
	if [ -f "$work/data/etc/init.d/dwsplit" ]; then
		chmod 755 "$work/data/etc/init.d/dwsplit" \
		    "$work/data/etc/hotplug.d/iface/95-dwsplit" \
		    "$work/data/usr/share/dwsplit/update.sh" \
		    "$work/data/usr/share/dwsplit/validate.sh"
	fi

	SIZE=$(du -sk "$work/data" | cut -f1)
	cat > "$work/control/control" <<EOF
Package: $pkg
Version: $PKG_VER
Depends: $deps
Section: $sec
Architecture: $arch
Installed-Size: $SIZE
Maintainer: dwsplit
Description: $PKG_DESC
EOF

	[ "$post" = "1" ] && cp scripts/.post-install "$work/control/postinst" && chmod 755 "$work/control/postinst"
	[ "$conf" = "1" ] && echo "/etc/config/dwsplit" > "$work/control/conffiles"

	# 打包：--owner/--group 固定 root；内层 tar 必须 ustar（opkg 不认 pax 扩展头）
	cd "$work"
	tar --format=ustar --owner=0 --group=0 --numeric-owner -czf data.tar.gz -C data .
	tar --format=ustar --owner=0 --group=0 --numeric-owner -czf control.tar.gz -C control .
	echo "2.0" > debian-binary

	out="${pkg}_${PKG_VER}_${arch}.ipk"
	rm -f "$OLDPWD/$out"
	tar --format=ustar --owner=0 --group=0 --numeric-owner \
	    -czf "$OLDPWD/$out" debian-binary data.tar.gz control.tar.gz

	echo ">> 构建完成: $out"
	ls -la "$OLDPWD/$out"
	cd "$OLDPWD"
	rm -rf "$work"
}

# 核心包
build_ipk dwsplit "$PKG_ARCH" root "nftables, flock, ip-full, jsonfilter, ubus, wget-ssl, ca-bundle" net 0 1
# LuCI 界面包（依赖核心包，纯 JS 用 all，安装后刷新 rpcd/uhttpd）
build_ipk luci-app-dwsplit all luci "dwsplit, luci-base" luci 1 0