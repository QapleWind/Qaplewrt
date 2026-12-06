#!/bin/sh
# dwsplit 清单更新：三大运营商及全量国内 IPv4 网段

DATA_DIR="/etc/dwsplit"
BASE="https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists"

log() { logger -t dwsplit-update -- "$*"; }

# 生成可用的备用源：raw.githubusercontent.com 在国内直连基本不可达
mirror_urls() {
	echo "$1" | sed 's|^https://raw.githubusercontent.com/\([^/]*\)/\([^/]*\)/\([^/]*\)/|https://cdn.jsdelivr.net/gh/\1/\2@\3/|'
	echo "https://ghfast.top/$1"
}

dl() { # $1=url, $2=out；按 原始源 → jsDelivr → ghfast 顺序回退
	local u
	# 注意：mirror_urls 输出的多行必须靠分词拆开，不能加引号
	for u in "$1" $(mirror_urls "$1"); do
		if wget -q -T 30 -O "$2.tmp" "$u" &&
		   /usr/share/dwsplit/validate.sh "$3" "$2.tmp"; then
			mv "$2.tmp" "$2"
			return 0
		fi
		rm -f "$2.tmp"
		log "源不可用，尝试备用: $u"
	done
	log "下载失败: $1"
	return 1
}

mkdir -p "$DATA_DIR"
# 与手动导入共用 flock，进程退出后由内核释放。
LOCK=/var/run/dwsplit-update.lock
exec 8>"$LOCK"
flock -n 8 || { log "已有清单更新正在进行"; exit 1; }
trap 'rm -f "$DATA_DIR"/*.tmp' EXIT
trap 'exit 1' HUP INT TERM

fail=0
dl "$BASE/chinanet.txt" "$DATA_DIR/chinanet.list" cidr || fail=1
dl "$BASE/unicom.txt"  "$DATA_DIR/unicom.list" cidr || fail=1
dl "$BASE/cmcc.txt"    "$DATA_DIR/cmcc.list" cidr || fail=1
# 全量国内清单始终加载，其他国内段留空时也明确走 WAN 兜底。
dl "$BASE/china.txt" "$DATA_DIR/china.list" cidr || fail=1

# 服务运行中（nft 表在）才热加载；用 enabled 判断的是开机自启，不准
if nft list table inet dwsplit >/dev/null 2>&1; then
	/etc/init.d/dwsplit reloadsets || fail=1
fi

[ "$fail" = "0" ] && log "清单更新完成" || log "部分清单下载失败"
exit $fail
