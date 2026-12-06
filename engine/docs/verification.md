# 本地验证记录

日期：2026-10-16（Asia/Shanghai）。环境：macOS ARM64，Go 1.26.9。测试使用 vendor、空模块缓存、`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`，未访问现网设备。

| 检查 | 结果 |
| --- | --- |
| `go test -mod=vendor -race -cover ./...` | 最新 192 个测试/子测试通过，0 失败；hpc CLI 69.4%，hpc-lab CLI 70.9%，policy 84.1%，executor 75.1% |
| `go vet -mod=vendor ./...` | 通过 |
| 解析器 fuzz，2 workers、5 秒预算 | 69,977 次执行，PASS；工具实际耗时约 6.4 秒 |
| macOS ARM64 本机构建 | 通过，`bin/hpc` |
| Linux ARM64、CGO_ENABLED=0 交叉构建 | 通过，`bin/hpc-linux-arm64`；未在 Linux 设备运行 |
| Linux AMD64、CGO_ENABLED=0 交叉构建 | 通过，`bin/hpc-linux-amd64`，静态 ELF；未在 Linux 设备运行 |
| 文档第 10.2 节草稿 | 加载与离线编译通过；28 项资源意图、20 项发布阻塞，can_apply=false |
| 实验配置 | 29 项资源意图、11 项发布阻塞，can_apply=false |
| 相同实验配置再次编译 | 与保存样本逐字节一致 |
| 同计划 diff | changes=[] |
| AI + 合成健康快照 | ai-to-us → us-ai → us-wg-01 / wan-telecom |
| AI + 无健康快照 | block；未默默回退到既有 WAN |
| 本地 dwsplit 原有回归测试 | 通过额外命令保护运行 32 项，全部通过；审查的 7 文件运行前后摘要不变 |
| dwsplit 当前本地源码 vs 固定副本 | 7 文件指纹、兼容报告、编译计划逐字节一致；source profile 为 1.4.4 |
| dwsplit 候选配置 | conditional，8 项源码/静态检查通过；can_apply=false，仍有 10 项发布阻塞 |
| dwsplit 计划确定性 | 当前本地源码与固定副本编译摘要相同，diff changes=[] |
| hpc-lab 原型 | 本机 CLI 八场故障演练通过，结果保存在 examples/executor-demo.json；全部 mode=simulation、can_apply=false |
| hpc-lab 本地 watchdog | 1 秒确认窗口、1.5 秒有界真实计时测试通过；控制器不再调用，模型自动回滚并保留保护 |
| hpc-lab 模型事务 | 确认、幂等、并发互斥、各阶段中断/失败、超时、最后确认快照、身份/租约/所有权冲突测试通过 |
| hpc-lab 路由模型 | dwsplit 回复方向恢复、可信入口选择器、DNAT 后目标、空表/throw/缺规则/隧道掉线/分类器丢失及全部保护丢失反例通过 |
| hpc-lab Linux ARM64/AMD64 | 两种 CGO_DISABLED 静态交叉构建通过；未在 Linux/路由器执行 |
| dwsplit 源码保留 | 本轮完成后，当前 7 文件仍逐项匹配固定 SHA-256 profile；未修改 dwsplit 运行源码 |

计划样本摘要：

- `examples/draft.plan.json`：`sha256:b5f32bacb8afcd76255cf5bcb7f4455ec48a7d2161d09353944651667b44b1e8`
- `examples/lab.plan.json`：`sha256:73857c08397ab5063b568e959dc8cc5991d9321290251b25b14ba6c42771599f`
- `examples/dwsplit.plan.json`：`sha256:c86f0b2655a524ab1578ac1aec55c79485c873c39949257b315ef037a598a167`

新增执行器与测试范围见 [hpc-lab 说明](executor-lab.md)。192 项包含此前 148 项及新增实验执行器/CLI 测试；dwsplit 原有 32 项属于另一套测试，为上一轮结果，本轮没有重复运行。表中的解析器 fuzz 记录为首版原型验证，不作为新增执行器的 fuzz 结论。

本次 CLI 演练的状态根目录为 `/private/tmp/hpc-executor-verified.plb3N9/`，该路径是可清理的临时实验数据。八场报告与每个 state.json 可供复核，不代表设备已应用或已验证。所有保护丢失场景明确报告 unsafe_unprotected_fallback，未将其包装为通过的真实防泄露测试。

本轮向“运营商分流项目”发送详细文档/实现信息的额外复核请求被自动审批拒绝；重新核实聊天身份后，仅发送了不含路径/源码/内部参数的协作进展。没有完成新执行器的跨聊天详细复核；此前 dwsplit 协调记录不能当作本次实现的独立代码审查。

以上只证明离线原型的本地行为。没有 DNS/路由/NSS/设备吞吐、执行器、发布或回滚的实机验收结论。

## 2026-10-16：统一执行方向与真实内核实验

用户提出复用现有执行能力后，已与运营商分流项目确认：Go 保留配置/校验/编译/解释，设备端复用扩展 dwsplit，避免两套常驻服务竞争写入。具体见 [合并方向](unified-execution.md)。本轮没有修改 dwsplit 源码，也没有连接、扫描或修改现网。

macOS 离线 race 测试 198 项测试/子测试通过，go vet 通过。另在无网卡、无磁盘、无主机共享目录的 Apple Virtualization ARM64 临时 Linux VM 中，真实运行 nftables/iproute2 与 UDP 报文测试：12 个行为/冲突场景通过，6 个准备校验测试及父测试通过，helper 父测试按设计跳过，HPC_KERNEL_TEST_EXIT=0。Linux 6.12.112、nftables 1.1.3、iproute2 6.15.0。参见 [实验边界与复现](kernel-lab.md)及[原始日志](kernel-tests-20261016.log)。这不是完整 dwsplit 服务、OpenWrt/fw4、真实 WG/NSS 或现网验收。原控制器 blocker 和 can_apply=false 保留。

## 2026-10-16：统一执行入口已在隔离版合并

已实现 dwsplit-exec，调用指纹匹配的原 dwsplit 1.4.4 函数，复用 nft/集合/路由/启动/停止/应急，新增共享协调锁、代次、当前 ID 幂等、多版确认快照恢复及有界看门狗。旧七文件基线不变，dwsplit 侧仅新增 integration/hpc 规范桥接与说明；Go 内嵌审查副本，source-check 通过。没有连接、扫描或修改现网，没有安装/启用生产服务。

- macOS ARM64：204 项 Go 测试/子测试通过，race、go vet 通过。
- 原 dwsplit：32 项受主机保护的回归通过，核心七文件摘要保持不变。
- 无网卡临时 Linux ARM64 VM：32 项测试/子测试通过，1 个 socket helper 父测试按设计跳过，来宾退出码 0；包括 7 个统一入口集成测试。
- Linux ARM64/AMD64：dwsplit-exec 和内核测试二进制静态构建通过，Linux 侧 vet 通过；AMD64 没有内核运行验证。

实际覆盖：原生命周期及 TUN 默认出口、模拟 netifd 下线/恢复、应急接管/恢复、严格/委派报文、跨版本新/旧连接保持、回滚恢复上一确认策略、停止/启动保留阻断、共享锁拒绝、规则缺失修复、未知资源拒绝、JSON CLI 错误 ID/动作/清理、stdin 空闲时 1 秒本地超时回滚。另验证缓存所选成员健康证据过期时禁止新的发布。

[机器可读报告](../examples/unified-verification.json)、[完整隔离日志](unified-tests-20261016.log)、[运行说明与限制](unified-execution.md)。UCI/ubus/jsonfilter/procd/cron 是合成平台夹具；nft/ip/conntrack/报文和原 dwsplit 写入函数是真实执行。未完成生产 OpenWrt 接管、进程外持久看门狗、重启恢复、fw4/NSS、真实双 WAN/WG 与双栈验收。控制器 blocker、can_apply=false 保留。

## 2026-10-16：OpenWrt 服务接管和进程外持久看门狗

已补上默认禁用的 OpenWrt 隔离服务覆盖层、独立 procd 恢复进程、root Unix socket、跨进程持久检查点、nft 写前意图恢复，以及墙钟/同次启动时长双重确认期限。主进程退出只释放句柄，不销毁拓扑；显式 stop 保留 guard 和独立看门狗。旧七文件仍逐项匹配 1.4.4 profile，新增 5 个覆盖层文件也有固定摘要检查。没有连接、扫描或修改现网，没有安装生产服务。

| 验证 | 最终结果 |
| --- | --- |
| macOS Go 测试/子测试 | 204 项通过，race / vet 通过；Linux 专用代码由来宾测试验证 |
| 原 dwsplit 主机保护回归 | 32 项通过，七文件基线未变 |
| OpenWrt ARM64 完整套件 | 49 项测试/子测试通过，helper 与单独运行的磁盘测试共 2 项跳过，来宾退出 0 |
| 私有 ext4 磁盘首次启动 | 专用测试通过，落盘未确认事务，文件与目录 fsync |
| 同盘第二次冷启动 | 专用测试通过，检查点字节摘要保持；旧 boot ID 拒绝，未创建 namespace，来宾退出 0 |
| 真实 rc.common/procd/ubus | 启停、刷新、合成热插拔、主进程 SIGKILL / respawn、看门狗 SIGKILL / respawn、配置禁用后 reload / stop 保留保护通过 |
| 独立恢复 | 发布进程退出后超时回滚、看门狗重启发现逾期、上一确认策略恢复、期限不续期通过 |
| 写入与保护 | nft 写前/写后中断恢复、候选 guard 替换、未知修改拒绝、缺失 guard 修复、空闲无检查点重写通过 |
| 时间调整 | 墙钟期限尚未来到而同次启动时长期限已到时，仍自动回滚 |
| 构建 | macOS ARM64 原生命令更新；Linux ARM64/AMD64 静态交叉构建通过，Linux ARM64 vet 通过 |

来宾是 OpenWrt 24.10.7 用户空间（PID 1 为真实 procd），配合 SHA 固定的 Alpine Linux 6.12.112 / nftables 1.1.3 / iproute2 6.15.0 测试运行时。VM 没有网卡或宿主共享目录；只挂载私有临时 ext4 镜像。原核心桥接的网络状态/UCI 读取仍是合成夹具，不能当作目标固件、真实 netifd/WAN/WireGuard、fw4 或 NSS 验收。

[实现、协议和复现](openwrt-service.md)，[机器报告](../examples/openwrt-service-verification.json)，[完整日志](openwrt-service-tests-20261016.log)，[冷启动日志](openwrt-reboot-tests-20261016.log)。整机重启后的自动拓扑重建仍关闭；多步 legacy 维护中断和未知所有权需要本地恢复。两次启动测试不是断电故障注入，也不承诺外部清除全部保护时零泄漏。


## 2026-10-18：隔离组件执行

真实 sing-box 1.14.2、AGH 0.107.79 与原 dwsplit 核心共同运行，完整 Linux ARM64 套件 31 项顶层测试通过、5 项按环境跳过，包含 4 项组件组合场景。验证实际 TCP/DNS、例外委派、严格 UDP 阻断、显式 pidfd 停止、逾期读回、首次失败保护、发布者 SIGKILL 独立恢复及回滚中断恢复。退出标记 HPC_COMPONENT_TEST_EXIT=0。本机 race/vet、Linux ARM64 vet、Linux ARM64/AMD64 交叉构建及 3 项管理 JS 回归通过。AMD64 未实际运行。

范围仅为静态 IPv4、测试 TCP 18080、无凭据 direct/SOCKS 和统一 AGH 片段；动态 DNS 证据、真实线路探测与生产接管未完成。见[组件执行说明](component-execution.md)及[完整验收与证据](../../homelab-architecture/phase-b-20261018/验收记录.md)。现网未改动。

## 2026-10-19：动态 DNS 与线路自动切换

在同一统一执行入口补齐来源/租约/剩余 TTL 绑定、先安装并读回再答复、真实组件与隔离承载探测、自动主备切换及恢复等待。管理侧继续 offline/read_only，未开放生产发布。真实健康结果来自核心与独立测试 WAN peer，不使用合成健康快照。

- 无网卡、无磁盘、无主机共享目录的 Linux ARM64 完整套件：39 项顶层测试通过，7 项跳过，`HPC_COMPONENT_TEST_EXIT=0`；其中新增 8 项运行态场景。
- 实际验证首次 DNS 后连接、CNAME 最短 TTL、缓存剩余 TTL、来源隔离、共享 IP 冲突和换租约撤销；同一 AGH 双 profile 并发与热缓存互不混用，软件 DNS 故障时没有国内回退查询。本地 A/PTR 在线路健康未知时仍可用。
- 实际验证接口断开/恢复、核心退出/重启、主备切换和恢复等待；健康备用线路上的旧连接保持，正常 DNS TTL 到期仅阻止新连接；手动组不隐式切换。运行监督进程被 SIGKILL 后，内核期限自行阻断；混合旧/新 ledger 状态被拒绝。
- 本机完整 Go race/vet、Linux ARM64 vet、Linux ARM64/AMD64 测试及执行命令交叉构建、原生命令构建、离线样例编译与 3 项管理 JS 回归通过。AMD64 未实际运行。
- DNS/SDWAN 七文件基线不变；原 dwsplit 七文件、规范桥接和五个服务覆盖文件校验通过。

7 项跳过包含 5 个由 namespace 子进程执行的 helper 父测试，以及未启用的真实 OpenWrt/procd 和跨启动磁盘场景；不计入通过数量。原始串口日志仅规范化行尾，见[阶段 C 验收与证据](../../homelab-architecture/phase-c-20261019/验收记录.md)，复现和语义见[动态 DNS 说明](dynamic-dns-failover.md)。

当前仍限定显式隔离租约、固定 IPv4 和 TCP 18080；真实 DHCP/netifd/fw4 接线、双 ISP、凭据、WireGuard、完整 UDP/IPv6/NSS 与目标固件适配未验收。`can_apply=false` 和生产 blocker 保留，现网服务未改动。
