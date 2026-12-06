# Linux 内核实验适配器

`internal/netnslab` 已实际调用 nftables/iproute2 写入 Linux 内核，并发送 IPv4 UDP 报文验证路由、conntrack 和失败保护。后续已接入[与 dwsplit 合并的执行入口](unified-execution.md)，通过原核心函数进行合成平台下的生命周期测试。没有生产发布入口。

## 首轮结果（合并前）

环境：Apple Virtualization 本地 ARM64 虚拟机，Linux 6.12.112、nftables 1.1.3、iproute2 6.15.0、Alpine 3.22.6。虚拟机只有内存和串口，无网卡、磁盘或主机共享目录。来宾根网络命名空间只有 lo；内部五个命名空间用 veth 连接。出口用合成接口模拟，没有真实 WireGuard、运营商或互联网连接。

[完整内核测试日志](kernel-tests-20261016.log)记录 12 个行为/冲突场景通过、6 个输入校验测试及父测试通过。用于子进程的 socket helper 在父进程正常跳过，实际由命名空间内子进程执行。退出标记 `HPC_KERNEL_TEST_EXIT=0`。

后续原函数统一入口的最新验收见 [合并说明](unified-execution.md)和[独立日志](unified-tests-20261016.log)，保留首轮记录以区分简化夹具与真实源码函数的验证范围。

| 场景 | 内核实际结果 |
| --- | --- |
| 应用并确认 | 严格源收到 t1 的 UDP 应答；委派源仍收到 WAN 应答；ct mark 分别为 256 和 101 |
| 回复方向 | dwsplit 整值恢复 HPC ct mark 后，回复仍正确返回 LAN；RPDB 的源与入口限制有效 |
| SNAT | 真实 masquerade 后的 conntrack 回复正确解 NAT 并返回 LAN |
| HPC 表变空 | 独立 forward guard 阻断 WAN 回落 |
| HPC 规则删除 | 同上 |
| HPC 分类器删除 | 同上，委派源仍可走 WAN |
| 隧道模拟接口删除 | 内核删除该接口路由后仍不能直连 |
| 1 秒确认超时 | 有界本地看门狗回滚，保留 guard，严格源阻断 |
| 显式回滚 | 同上 |
| 所有保护与分类器清除、表变空 | 实际出现 WAN 回落；确认检查拒绝，不伪称仍有保护 |
| 表 / rule 优先级 / nft 表各被占用 | 三个场景均在内核资源写入前拒绝 |

正常应用/确认/回滚以及不改变接口的故障场景，对 dwsplit、其他 nft 表及未分配路由/规则做前后摘要比较。接口删除会让内核自动删除 main 的连接路由，该故障不声称整个 foreign 摘要不变。dwsplit 本地 7 文件指纹仍与审查版本匹配，源码未修改。

## 写入边界

- `Prepare` 校验原型计划摘要、环境绑定、有限操作及资源租约，再生成不可由外部注入命令的实验 Spec。控制器和模拟计划的 `can_apply=false` 及发布 blocker 保留；这不是生产发布授权。
- `Create` 要求 Linux、root、启动参数 `hpc.isolated_vm=1`，并确认 VM 根命名空间没有外部网络接口。它创建随机名称的全新命名空间，记录 inode。没有接受现有 namespace、设备地址、SSH、任意脚本或远端 API 的接口。
- 调用 `exec.CommandContext` 参数数组，nft 文本仅由已校验的类型生成，通过 stdin 交给 nft；不使用 shell。写前 `nft -c`，独立 guard 先安装，classifier 最后切换；单个 nft 表替换在一批中完成。路由与 nft 之间不具全局原子性。
- 首版固定合成拓扑及表 200/201、pref 10000/10001、mask ff00、hook -151。路由/rule protocol 242 只是本实验登记值，不是生产全局分配。不会复用 dwsplit 的 100–105 表或 mark。
- 真实读取 nft JSON、路由和规则，保存确认基线；确认时检查漂移。命名空间 inode 不匹配时拒绝继续。回滚逐项删除明确的路由/rule，不按优先级或表号清空其他所有者资源；所有权不明进入 `needs_local_recovery`。
- 每个实验目录保存私有锁、fsync 后的事务意图、命令审计及内核读回。后续统一入口已支持多版发布、上一确认快照恢复、代次与共享协调锁，详见合并文档；重启恢复、认证与生产租约服务尚未接入。当前 watchdog 在实验进程内运行，进程死亡不代表有独立持久看门狗。

本轮 dwsplit 侧使用固定 IPv4 mark/恢复/hook 语义夹具，合成 WAN 和地址段；没有执行完整 OpenWrt UCI/procd 服务，也没有验证应急探测、fw4、NSS 或真实双 WAN。IPv6 LAN 转发在实验中保守阻断；IPv6 业务、output、ICMP/related、动态域名/ASN、实际隧道健康、未回复 UDP 的连接保持、真实 TCP 与真实 DNAT 发布路径仍需专门验收。已验证的 NAT 场景是 SNAT 的回复解 NAT，不等于完整端口映射验收。

## 复现

已有 NIC-free 隔离 Linux VM 可编译此包测试，以 VM 启动参数显式声明实验用途，并把项目的 examples 与固定源码 fixture 放到 `/work/`：

```sh
HPC_KERNEL_TEST=1 go test -mod=vendor -v ./internal/netnslab
```

普通 `make check` 不创建网络命名空间：macOS 只运行原有离线测试和新输入校验，Linux 默认跳过实际内核场景。必须显式选择内核实验，且通过主机互锁。

Apple Silicon macOS 可用本仓库的 RAM-only VM 夹具复现。Python 需 3.9+，Swift 使用系统 Command Line Tools；下载仅由显式 `--fetch` 触发。包 URL 和 SHA256 固定在 `tools/kernel-runtime-lock.json`，校验通过才提取，绝不运行 Alpine 安装脚本，也不向主机安装 Linux 包。

```sh
TASK_VM_DIR=$(mktemp -d /tmp/hpc-kernel.XXXXXX)
python3 tools/prepare_kernel_root.py --fetch \
  --downloads "$TASK_VM_DIR/downloads" --root "$TASK_VM_DIR/root"
make GO=/path/to/go kernel-test-binary
python3 tools/pack_kernel_initramfs.py --root "$TASK_VM_DIR/root" \
  --test-binary build/netnslab.test-linux-arm64 \
  --entry-binary build/dwsplit-exec-linux-arm64 --output "$TASK_VM_DIR/initramfs.gz"
swiftc tools/isolated-vm.swift -o "$TASK_VM_DIR/isolated-vm"
codesign --force --sign - --entitlements tools/isolated-vm.entitlements.plist "$TASK_VM_DIR/isolated-vm"
"$TASK_VM_DIR/isolated-vm" "$TASK_VM_DIR/root.Image" "$TASK_VM_DIR/initramfs.gz"
```

Swift 夹具默认 180 秒终止，正常测试完成即关闭 VM。判断测试成功须看到日志中的 `HPC_KERNEL_TEST_EXIT=0`，不能仅凭 VM 进程退出 0。全部命名空间和报文都在来宾内存中，关闭后消失。

测试发现 Linux 6.12 不支持这里原先使用的动态寄存器 OR 表达式；已改为匹配已知 ct 编码，再用常量编码合并 packet mark 的掩码位。这是本轮内核实验修正，原 JSON 模型无法检测该 nft 能力差异。

虚拟机启动方式参考 [Apple 的 Linux 虚拟机文档](https://developer.apple.com/documentation/virtualization/running-linux-in-a-virtual-machine)，mark 写入语义参考 [nftables 官方文档](https://wiki.nftables.org/wiki-nftables/index.php/Setting_packet_connection_tracking_metainformation)。以上来源说明 API/原语；测试结论来自本轮本地运行。
