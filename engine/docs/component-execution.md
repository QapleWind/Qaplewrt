# 组件执行与组合恢复：离线实验

本阶段把同一份 PolicyBundle 编译成真实 sing-box、AdGuardHome 和网络执行意图，交给已有 dwsplit 隔离入口共同发布。`hpc-agent` 是同一 Go 项目内的设备侧实验命令；管理页面仍只编辑、预览，没有开放发布按钮。所有执行要求专用虚拟机启动标志、root 身份、根网络空间只有 lo 和私有检查点，不能指定现网设备或任意已有 namespace。

## 所有者与实际路径

| 程序 | 职责 |
| --- | --- |
| HPC / hpc-agent | 校验和编译统一配置，协调组件版本、发布、确认、恢复及状态读回 |
| dwsplit | 复用原核心函数和统一隔离桥接，保留运营商集合、WAN、mark、策略路由和原生命周期 |
| sing-box | 运行编译出的软件出口，本次验证真实 SOCKS 和 direct 协议 |
| AdGuardHome | 运行同一配置投影出的 DNS 分组上游、缓存和本地域名记录 |

实验中的严格保护表和核心入口表由统一隔离执行库持有，使用独立资源登记和检查点，不接管 dwsplit 的既有资源。生产网络侧适配仍需归入同一个 dwsplit 生命周期，避免独立服务竞争写入。nftables 是执行工具，dwsplit 是使用它的执行器。

数据路径是 `测试 LAN → 原 dwsplit 选路及严格保护 → 选中出口 namespace → TCP 重定向 → sing-box → 测试目标`；明确的来源例外继续走原 WAN 逻辑。DNS 路径是 `AGH → 国内测试上游` 或 `AGH → sing-box DNS → 所选软件出口 → 指定测试 DNS`。测试 IP 都是文档保留地址。

为了观测两个出口及版本恢复，实验为两个固定出口 namespace 各启动一组 AGH/core。这是测试拓扑；最终产品仍按一个统一 DNS 服务和一个软件核心规划，不能把此处两份进程配置直接作为生产部署方案。

## 发布和恢复

1. 编译配置、检查源码和二进制摘要，使用真实组件执行配置检查。
2. 持久化候选组合版本，先安装受管流量暂停保护，再停止旧组件、启动候选组件。
3. 检查确切版本的真实 executable、完整 argv、namespace、配置和内核语义；实际查询 AGH API、DNS，并经真实核心发起请求。
4. 通过已有网络发布事务写入配置，保存 pending 状态，解除暂停，等待显式确认。
5. 确认时重新读回，并在原持久期限内一起提升组件及网络的已确认版本。相同 ID 重试不延长期限；旧 generation 或重复 ID 改内容被拒绝。
6. 失败、逾期或发布者中断时，独立 watchdog 从私有检查点恢复：暂停保护 → 网络恢复 → 组件恢复并验证 → 解除暂停。不能核实的资源漂移保留保护并报错。

停止组件显式取得固定 Linux 6.12 内核上的 pidfd 进程句柄，取得失败则拒绝发信号，不退回数字 PID，重新核对 start time 和真实 executable 后发信号；有界确认进程退出后才继续启动。只处理登记过的本实验进程。原有网络执行器在登记组件后拒绝绕过组合事务独立发布或维护生命周期。

## 构建和复现

```sh
make GO=/path/to/go build
./bin/hpc-agent compile --config examples/components.yaml \
  --health examples/health.yaml --synthetic-fixture > /tmp/component-bundle.json
make GO=/path/to/go kernel-test-binary
```

`compile` 只产生本地 JSON；`--synthetic-fixture` 仅刷新明确标注为 lab/illustrative 的样例租约及健康时间，不表示发现了真实设备或线路状态。软件出口保持 software 类型，测试 veth 不能解释为真实 WireGuard。

按 [kernel-lab.md](kernel-lab.md) 准备新的 Alpine 根目录和 VM。组件锁定信息见 [component-runtime-lock.json](../tools/component-runtime-lock.json)：复用指定 SDWAN 核心；AGH 从所列官方 URL 下载，先校验完整压缩包摘要再提取，再核对二进制摘要。打包器会再次校验两份二进制，不自行联网。下面所有路径由调用方显式提供，输出 root 必须不存在：

```sh
python3 tools/pack_components_vm.py \
  --base-root "$TASK_VM_DIR/root" --root "$TASK_VM_DIR/component-root" \
  --test-binary build/netnslab.test-linux-arm64 \
  --agent-binary build/hpc-agent-linux-arm64 \
  --entry-binary build/dwsplit-exec-linux-arm64 \
  --sing-box ../sdwan-egress-gateway/build/firmware/overlay-v2/usr/libexec/sdwan-gateway/sing-box \
  --sing-box-licenses ../sdwan-egress-gateway/licenses \
  --adguard "$TASK_COMPONENT_DIR/AdGuardHome" \
  --test-pattern Test --output "$TASK_VM_DIR/components.gz"
"$TASK_VM_DIR/isolated-vm" "$TASK_VM_DIR/root.Image" "$TASK_VM_DIR/components.gz"
```

必须看到 `HPC_COMPONENT_TEST_EXIT=0` 才表示通过。仅 VM 程序退出成功不够。没有网卡、磁盘或主机共享目录；测试进程及网络状态在关闭 VM 后消失。测试会跳过未启用的真实 OpenWrt/procd 和持久磁盘启动场景，这些场景不能计入本轮结果。

## 阶段 B 范围与后续

实现静态 IPv4 来源 AND 目标 CIDR、显式来源例外、两份无凭据 direct/SOCKS 软件配置、AGH 分组上游/本地 A 记录，以及组合发布和恢复。报文入口仅支持测试 TCP 18080；UDP 和其他出口入口流量阻断。真实请求测试证明的是上述固定路径。

阶段 B 当时未包含动态 DNS 回答到地址集合的 TTL/首次连接闭环与真实线路探测。阶段 C 已在同一隔离环境补齐这两项及自动切换、恢复等待和连接保持，见 [动态 DNS 与线路自动切换](dynamic-dns-failover.md)。阶段 B 的静态配置档继续保留。

凭据读取、WireGuard、完整 UDP/TUN、IPv6、NSS、目标 OpenWrt 原生包兼容及管理页面发布仍未完成。`mode=isolated_components`、`can_apply=false` 及生产 blocker 保留；本阶段无现网配置、安装、重启或部署。
