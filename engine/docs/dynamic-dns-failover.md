# 动态 DNS 与线路自动切换：隔离执行

本轮在同一 HPC 项目内增加 `source_ttl_front` 配置档与 `hpc-agent runtime`。前置 DNS 和健康监督使用同一版本、检查点与协调锁，不增加数据库，也不重写 AGH、软件协议或 dwsplit。管理页面继续离线编辑和预览，没有开放生产发布。

## 路径和身份

```text
LAN 客户端 → agent DNS 前置（UDP/TCP 192.0.2.1:15553）
            → 按真实源 IP、租约及统一业务规则选择 resolver profile
            → 已选出口 namespace 内的 AGH → 国内上游 / sing-box DNS
            → 检查最终 CNAME/A、剩余 TTL、策略与核心实例
            → 登记来源 IP + 目标 IP + 逻辑 group，内核安装并读回
            → 检查 ACK 剩余期限 → 返回 DNS 答复

新连接 → 动态选择 mark → 原有固定出口路由 → 真实 sing-box
健康探测 → 各核心 SOCKS 入口 → 独立 WAN 测试 peer → 回显 WAN 身份
```

原来源来自 socket，终端自报 ECS 等附加信息被丢弃。AGH 看到受控 profile 地址：`127.0.0.10` 使用完整软件上游和独立客户端缓存，其余后端查询使用国内默认上游。本轮两个出口各运行一组 AGH/core，沿用阶段 B 的观测拓扑，不代表产品最终需要两组服务。

AGH 客户端配置参考[官方配置说明](https://github.com/AdguardTeam/AdGuardHome/wiki/Configuration)。固定 v0.107.79 中显式关闭 `dns.pending_requests.enabled`，避免跨 profile 同名请求合并；`fallback_dns` 保持空。真实测试覆盖同一 AGH 的冷缓存并发、双向热缓存，以及软件上游失败时国内上游收到零次相应查询。启动核对客户端上游、缓存字段 API 与保存的禁合并配置。

本地命名空间、本地记录及私有 PTR 在线路选择之前处理。已配置本地 A/PTR 不依赖软件线路健康；未知受保护 PTR 返回 NXDOMAIN。

## 期限、冲突和连接

- 只接纳原问题可达的完整 CNAME→A 链；最多 8 个别名跳转和 16 个 A 地址。无关回答、附加地址、错误问题/事务及零 TTL 不授权转发。绑定最长 300 秒，取链上最短剩余 TTL 与来源租约较小者。
- 发布包摘要、运行 epoch、来源租约 ID/版本和核心 PID/start time 共同围栏旧结果。监督用纳秒 `CLOCK_BOOTTIME`，不受墙钟校正影响。ACK 前需仍有至少 150 毫秒的有效期限，且所选出口证据未改变；安装和读回耗尽期限则返回 SERVFAIL。
- 运行时 nft 表结构固定，仅更新有超时的集合。更新先持久化 pending，再开启双向发布门控；临近写入重算剩余时间并保守扣减，检查内核实际到期不晚于原绝对期限后才解除门控。失败保留门控。恢复读回须能完整归属于旧或新一个 ledger，不能逐元素拼合两代权限。
- 同一来源、同一 IP 的并存 DNS 证据若要求不同 group，先撤销旧放行并隔离该 tuple，定向清理该来源/目标的 conntrack，再拒绝答复。满容量也必须完成撤销。不同来源独立处理；不以最后一次查询覆盖冲突。
- DNS TTL 到期限制新连接。已有连接保留实际出口 mark，并继续受来源、健康和监督租约约束；正常 TTL 到期不切断它。冲突、换租约、核心故障、监督失效等显式撤销会阻断相关连接。恢复主线只改变新连接，健康备用线路上的旧连接保持原路径。核心重启会丢失用户态连接，应用可能需要重连。
- 未观察到有效证据的受管目标保持阻断，包括未经过前置的终端热缓存。运行实例重启清除旧授权并围栏旧回执，按当前租约重建；终端重新查询时可使用 AGH 热缓存的剩余 TTL，不重新起算权威 TTL。

默认每秒探测，连续 2 次失败判坏，连续 2 次成功且等待期结束后恢复。默认监督期限为 5 秒；配置公式为 `3 × interval_seconds + 2`。探测不持有协调锁，普通 DNS 不等待故障线路探测；提交时重新验证 epoch、bundle、探测代次和核心实例。新核心不能清掉尚未结束的等待期。手动组失效保持阻断，不隐式选择其他成员。

固定 mark 始终对应固定出口，切换不改旧 mark 的路由指向。接口失效删除路由后，只允许修复已读回资源的已知缺项；自有 typed route 由受限适配器补齐，dwsplit 路由由原 `watch-once` 函数恢复。未知规则、路由或表结构不接管。新连接与回复方向均有监督保护，运行进程被 SIGKILL 后不依赖用户态继续刷新即可失效阻断。

## 运行与验收

新样例为 [runtime.yaml](../examples/runtime.yaml) 和 [runtime-clients.yaml](../examples/runtime-clients.yaml)。后者是明确的隔离租约夹具，包含文档 IP、租约 ID 和有效时长；不是 DHCP 发现结果。`runtime-lease` 提供受限换租约入口，先阻断旧身份并清理该来源的连接，再启用新版本；不全局 flush。

主机上可以离线编译和检查：

```sh
make GO=/path/to/go build
./bin/hpc-agent compile --config examples/runtime.yaml --synthetic-fixture
make GO=/path/to/go kernel-test-binary
```

`--synthetic-fixture` 仅刷新样例资源租约的时间；运行态健康来自真实测试探测，不读取 `health.yaml`。所有执行要求 VM 启动标志、私有检查点、固定 namespace 身份及根网络空间只有 lo。前置 helper 另外要求处于同一检查点登记的 router namespace。

按 [kernel-lab.md](kernel-lab.md) 准备新的 RAM-only Linux 根目录，按 [component-execution.md](component-execution.md) 打包固定真实组件。使用 `--test-pattern Test` 运行包含本轮用例的完整套件，以 `HPC_COMPONENT_TEST_EXIT=0` 为成功依据。测试框架没有网卡、主机共享目录或磁盘。

下面命令仅用于该隔离来宾，路径均在来宾内存中：

```sh
/hpc-agent init --state-dir /run/runtime-review \
  --config /work/examples/runtime.yaml --environment /work/examples/executor-environment.yaml \
  --dwsplit-source /work/internal/policy/testdata/dwsplit-1.4.4 --synthetic-fixture
/hpc-agent publish --state-dir /run/runtime-review --config /work/examples/runtime.yaml \
  --dwsplit-source /work/internal/policy/testdata/dwsplit-1.4.4 --synthetic-fixture \
  --expected-generation 0 --id runtime-v1
/hpc-agent confirm --state-dir /run/runtime-review --id runtime-v1
/hpc-agent runtime --state-dir /run/runtime-review \
  --clients /work/examples/runtime-clients.yaml --duration 5m
```

`status --state-dir ...` 返回按当前监督期限重新判定的状态，过期不再显示 healthy。`runtime-lease --state-dir ... --client-source 192.0.2.21 --client-lease NEW_ID` 在同一协调锁下更新租约版本。运行命令为实验有界运行，时长限制 1 秒至 10 分钟。

## 当前能力边界

本轮只支持固定隔离 IPv4、域名 exact/suffix/exclude、无凭据 direct/SOCKS 和测试 TCP 18080 数据路径。前置 DNS 同时支持 UDP/TCP；这不代表 UDP 业务转发已经实现。动态模式不混合静态 CIDR/ASN/地区规则，不能表达的配置明确拒绝；阶段 B 的静态配置档保留。

未知来源或外部新入站到严格受管客户端受保护，需保留入站服务的主机应使用明确的例外范围。仅来源 IP 与目标 IP 无法提供完整应用/进程身份；未经过前置的加密 DNS、终端忽略 TTL 和未观察到的共享 IP 意图不在识别保证内。

真实 DHCP/netifd/fw4 事件接线、生产凭据、原生目标固件、整机断电重建、真实双 ISP、WireGuard、NSS 和完整 IPv6/UDP 仍需目标适配与验证。本轮没有现网发布，管理侧 blocker、只读模式与 `can_apply=false` 保留。动态 DNS、切换与恢复的验收来自临时 VM，不能当作现网性能或生产兼容性结论。
