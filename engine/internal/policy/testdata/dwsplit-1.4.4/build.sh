#!/bin/sh
# dwsplit 一键构建脚本（双包）
# 用法：在本目录（含 root/ luci/ scripts/）执行  ./build.sh
# 产物：
#   dwsplit-<版本>.apk              核心包（init.d + config + update.sh）
#   luci-app-dwsplit-<版本>.apk     LuCI 界面包（DEPENDS: +dwsplit，纯 JS 用 noarch）
#
# 按 OpenWrt 惯例功能包与界面包分离：核心可单独安装；界面包依赖核心包。

set -e

PKG_VER="1.4.4"
PKG_ARCH="noarch"   # 核心仅含 shell 脚本，架构无关
PKG_DESC="Carrier-based (CT/CU/CMCC) destination policy routing with LuCI UI"

cd "$(dirname "$0")"

[ -d root ] && [ -d luci ] && [ -f scripts/.post-install ] || { echo "错误：需要 root/、luci/ 和 scripts/.post-install（隐藏文件必须保留）"; exit 1; }

# 1. 准备打包工具 apk-tools-static（无 root 的 x86_64 主机构建）
if [ -z "${APK:-}" ] && [ ! -x /tmp/apk-static-bin ]; then
	echo ">> 下载 apk-tools-static…"
	F=$(wget -qO- https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/ \
		| grep -o 'apk-tools-static-[0-9.]*-r[0-9]*\.apk' | head -1)
	wget -qO /tmp/apktools.apk "https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/$F"
	mkdir -p /tmp/apktools-x && tar xzf /tmp/apktools.apk -C /tmp/apktools-x 2>/dev/null
	cp /tmp/apktools-x/sbin/apk.static /tmp/apk-static-bin
	chmod +x /tmp/apk-static-bin
fi
APK=${APK:-/tmp/apk-static-bin}

# root/container root does not require user namespaces.
run_build() {
	if [ "$(id -u)" = 0 ]; then "$@"; else unshare -rm "$@"; fi
}

# 2. 修正权限（可执行文件必须 0755）
chmod 755 root/etc/init.d/dwsplit \
          root/etc/hotplug.d/iface/95-dwsplit \
          root/usr/share/dwsplit/update.sh \
          root/usr/share/dwsplit/validate.sh \
          scripts/.post-install

# 3. 核心包（unshare -rm：把文件属主映射为 root，普通用户也能打出 root 属主的包）
rm -f "dwsplit-${PKG_VER}.apk"
run_build sh -c "
	chown -R 0:0 root
	$APK mkpkg \
		--info 'name:dwsplit' \
		--info 'version:$PKG_VER' \
		--info 'arch:$PKG_ARCH' \
		--info 'license:MIT' \
		--info 'description:$PKG_DESC' \
		--info 'maintainer:dwsplit' \
		--info 'origin:dwsplit' \
		--info 'depends:nftables flock ip-full jsonfilter ubus wget-ssl ca-bundle' \
		--files root \
		-o $PWD/dwsplit-${PKG_VER}.apk
"

# 4. LuCI 界面包（依赖核心包，纯 JS 资源用 noarch，安装后刷新 rpcd/uhttpd 菜单）
rm -f "luci-app-dwsplit-${PKG_VER}.apk"
run_build sh -c "
	chown -R 0:0 luci
	$APK mkpkg \
		--info 'name:luci-app-dwsplit' \
		--info 'version:$PKG_VER' \
		--info 'arch:noarch' \
		--info 'license:MIT' \
		--info 'description:$PKG_DESC' \
		--info 'maintainer:dwsplit' \
		--info 'origin:dwsplit' \
		--info 'depends:dwsplit luci-base' \
		--script 'post-install:scripts/.post-install' \
		--files luci \
		-o $PWD/luci-app-dwsplit-${PKG_VER}.apk
"

echo ">> 构建完成:"
ls -la "dwsplit-${PKG_VER}.apk" "luci-app-dwsplit-${PKG_VER}.apk"