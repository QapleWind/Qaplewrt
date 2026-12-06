# 本地 dwsplit 1.4.4 源码兼容性审查

审查日期：2026-10-16（Asia/Shanghai）。对象是工作区 `openwrt-carrier-routing-dwsplit/luci-app-dwsplit-源码/pkg/` 的当前文件，不是初始 ZIP、历史 1.3.6 或其他 worktree。两个打包脚本标注 1.4.4。没有读取设备状态、安装软件或连接现网；dwsplit 源码未修改。

结论：**存在可设计的前置标记协同方式，但目前只有源码契约和离线模型，不能确认实机可共存。** 不能仅因 HPC 使用高位 mark 就宣布兼容：dwsplit 本身整值写 mark，且 output 探测规则先于非零标记跳过条件。

## 审查证据与身份

指纹清单见 `internal/policy/dwsplit-profile.json`，覆盖 init、UCI 默认配置、iface hotplug、update、validate 和两个打包脚本共 7 文件。文件副本保存在 `internal/policy/testdata/dwsplit-1.4.4/`，供独立离线测试；运行时检查器只读取摘要，不执行这些脚本。

- Profile：`local-dwsplit-1.4.4-v1`
- 7 文件清单摘要：`sha256:4a39ab1e5b5a2d9215915fb157f0792f0ecc5dcd185bc56ec5138f44f0efc414`
- init 脚本 SHA-256：`d7cd19ddeff81c4762fbdc3aa3f6d2b6a5ec8933d58a7c3667e220a12d0701b3`
- 任一被审查文件变化、缺失或是符号链接，`compat` 返回 `incompatible / dwsplit_source_unreviewed`；不自动套用旧结论。

这套指纹识别本地已审查内容，不是签名，也不证明设备安装的版本。

## mark、规则链和路由表

以下行号均指 `pkg/root/etc/init.d/dwsplit` 当前副本。

| 资源 | 本地源码行为 | 证据行 |
| --- | --- | --- |
| nft 表 | `inet dwsplit`；集合 ct4/cu4/cmcc4/cn4 | 357–401 |
| prerouting | `type filter hook prerouting priority mangle`，policy accept | 375–386 |
| output | `type route hook output priority mangle`，policy accept | 387–399 |
| mark 100 / 0x64 | 未命中运营商集合：默认 WAN 或配置的代理 TUN | 145–156、385、398 |
| mark 101 / 0x65 | ct4 电信；对应路由表/规则优先级 101 | 228、381、394 |
| mark 102 / 0x66 | cu4 联通；对应表/优先级 102 | 229、382、395 |
| mark 103 / 0x67 | cmcc4 移动；对应表/优先级 103 | 230、383、396 |
| mark 104 / 0x68 | cn4 剩余国内；对应表/优先级 104 | 231、384、397 |
| mark 105 / 0x69 | output ICMP 探测包标记；此规则不写 ct mark | 390–391 |
| 业务 ip rule | `pref N fwmark N table N`，N=100..104；未指定 mask，整值匹配 | 59–71、225–233 |
| 探测表/规则 | 表 105，优先级 99；`iif lo oif DEV to TARGET/32 ipproto icmp` | 239–259 |
| 启动保留 | 检查 99..105 的规则优先级或同号路由表；占用则拒绝启动 | 489–500 |
| 协议族 | 两条链首均跳过非 IPv4，路由也为 IPv4 | 377、389、83 |

表 99 是启动检查预留项，不是业务转发表；表 105 为短时探测表。规则优先级 105 被启动检查保留，正常路径没有创建对应业务规则。停止路径仍尝试清理同号规则与表。

两条链的 `mangle` 为 -150；conntrack 处理通常位于 -200。若未来 HPC 前置链需要读写 conntrack 且先于 dwsplit，离线契约要求 `-200 < priority < -150`，同优先级不作为确定顺序。这是候选集成约束，仍需核实目标系统其他链。[nftables hook 与优先级](https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks)

## 关键交互与离线复现

| 场景 | 本地源码结果 | HPC 集成要求 |
| --- | --- | --- |
| 新连接已有非零 packet mark | 一般在 `meta mark != 0 accept` 退出本链 | HPC 首包先赋非零选择；仍需防后续其他链覆盖 |
| 已建立连接，packet mark=0、ct mark 非零 | 整值 `meta mark set ct mark` | HPC 恢复自身位段且保留其他位；校验方向和源范围 |
| ct state 仍为 new 的重传/UDP 包，packet mark=0、ct mark 已含 HPC 值 | 不进入 established/related 恢复，重新按目的分类并整值覆盖 packet/ct mark | 不能仅以 ct state new 判断“未选择”；提前按有效 HPC ct 编码恢复 |
| packet mark 有其他工具的非零值 | 在 ct 恢复前退出 | 不能依赖 dwsplit 帮助恢复 HPC；同时盘点 QoS/代理/WG 的 mark 用途 |
| 国内委派流量被附加 HPC 位 | 跳过 dwsplit；例如 101 OR 0x100 = 357，不再匹配原 `fwmark 101` | 委派和保留默认行为不分配 HPC 编码，不加“已处理”高位 |
| output ICMP echo-request 到 EMG_PING，原 mark 为 HPC 值 | 在非零 guard 前改为 105，原 ct mark 不变 | 排除探测目标与控制流量；需要单独 output 设计 |
| prerouting ICMP echo-reply 来自 EMG_PING | 在非零 guard/ct 恢复前退出本链 | 保留探测例外；不能无条件恢复互联网出口标记 |
| IPv6 | 直接退出，不进行运营商分类或 ct 恢复 | 拒绝宣称由 dwsplit 提供 IPv6 国内分流；HPC 双栈路径单独实现 |

`accept` 不代表后续其他 base chain 不能继续处理；这里的跳过条件只对 dwsplit 本链成立。未带 mask 的 fwmark 与 HPC 的带 mask 选路需要分别核实，RPDB 的后续查表/失败行为也不能由“已打标”保证。[ip rule 手册](https://man7.org/linux/man-pages/man8/ip-rule.8.html)

源码默认探测目标是 223.5.5.5，可由 UCI 改写；离线测试将其设为文档地址 203.0.113.254，未发出任何 ping。同设备上其他到该目标的本机 ICMP 也可能命中探测规则。HPC 不能假定源码默认值就是现网配置。

## 路由与重载生命周期

- 正常更新：表 100–104 先 flush，复制 main 的非默认 IPv4 路由，再安装所选出口默认路由。首选离线时依次尝试默认、电信、联通、移动、其他；全无可用出口时加入 unreachable default。代理 TUN 存在时表 100 直接指向 TUN。见 82–155、225–233。
- 应急启用：flush/rebuild 表 100–104，将各表默认出口改到应急接口；恢复时再次清表重建。不能把严格美国组挂到这些表上，否则应急会改变其出口。见 277–336。
- `reloadsets`：批处理只 flush 四个 dwsplit 集合，随后 FORCE_REFRESH 路由；不是只改集合，也不自动重建丢失的 nft 表。见 404–432、562–570。
- netifd 的 ifup/ifdown/ifupdate 调用 refresh_routes；路由看护每 5 秒检测，可能重新写入 dwsplit 表。HPC 复用这些表会与其看护竞争。见 hotplug 脚本及 init 183–233。
- 停止：有 OWNED_FILE 时删除 `inet dwsplit`，删除探测规则，清表 100–105；不拥有资源时跳过。未执行全局 flush ruleset/conntrack。见 545–560。
- main 的非默认路由会被复制：未来新增 WG endpoint/内部路由可能进入这些表，必须检查递归、DNAT 和回程。源码复制动作不是实际连通性证明。
- fw4 reload 后表是否保留、NSS/ECM 是否重新分类，未验证。源码的路由看护不能替代对 nft 链、动态集合和加速状态的完整对账。

## 控制器新增检查

`hpc compat --config FILE --dwsplit-source DIR` 接受本地项目根或 pkg 根，输出 reviewed source contract、实际文件摘要、拟议执行资源、检查项、诊断与未验证条件。`compile --dwsplit-source DIR` 将同一审查结果写入计划的 `compatibility_contract` 资源，并保留实机集成阻塞项。

| 拒绝/待补条件 | 诊断 |
| --- | --- |
| 低位 mark 冲突 | dwsplit_mark_overlap |
| 路由表 99..105 或规则优先级范围交叠 | dwsplit_table_collision / dwsplit_rule_priority_collision |
| hook 在 -200 之前/同时，或 -150 之后/同时 | dwsplit_hook_order |
| namespace=dwsplit | dwsplit_namespace_collision |
| 委派/保留默认出口被配置 HPC mark | dwsplit_delegation_mark |
| 活动策略把 IPv6 委派给 dwsplit | dwsplit_ipv6_delegation |
| 关闭连接保持 | dwsplit_conntrack_contract |
| 源码指纹变化或配置版本不符 | dwsplit_source_unreviewed / dwsplit_version_mismatch |
| mask、表、优先级、hook 或版本缺失 | unresolved，不推定空闲值 |

低 7 位 `0x7f` 是 HPC 检查器的**保守分配禁区**，不是 dwsplit 实际采用的 mask，更不代表 dwsplit 只写低 7 位。高位方案仅在前置选择/恢复与明确委派等条件成立时可设计；其他工具的占用仍未知。

已明确配置 `implementation_version: "1.4.4"` 时，普通 validate/compile 也拒绝上述已知静态冲突。未提供源码目录的编译没有源码身份检查；本地审查无法清除部署/现网版本验证要求。

`status: conditional` / 退出 0 只表示本地指纹一致且所列静态资源条件通过；`unresolved` 或 `incompatible` 返回 1。所有状态固定 `can_apply: false`。用户自填 verified 字段不能清除 `dwsplit_live_integration_unverified` 阻塞。

## 测试与复现

```sh
make GO=/path/to/go check
make GO=/path/to/go compat-local
make test-dwsplit-local
```

`make check` 使用固定源副本，测试 mark/链/路由资源冲突、源码漂移、IPv6 委派和发布阻塞；从真实 `nft_setup` 输出提取规则，有限参考解释器复现表中的 packet/ct 交互。解释器不支持的规则会报错，不是完整 nftables 模拟器。

路由生命周期测试调用固定源脚本中的真实函数，以 mock ip/nft/ubus/ping 等记录参数，验证正常、应急、恢复、reload、hotplug、stop、probe 的资源范围，以及启动占用拒绝和集合重载范围。所有可写状态在临时目录，系统 crontab 修改被 mock。

`compat-local` 检查当前 sibling 源码，而非只检查固定副本。`test-dwsplit-local` 在额外命令保护下运行本地原有 32 项回归测试；运行前后检查 7 文件摘要，不生成源码目录中的 pycache。

本次结果：Go 共 148 个测试/子测试通过，其中 64 个为 dwsplit 专项；本地原有 32 项回归也全部通过。竞态检查与 go vet 通过。本地当前源码和固定副本生成的兼容报告、计划逐字节一致；未修改审查的 dwsplit 源文件。详细记录见 [verification.md](verification.md)。

没有运行 nft 内核语法检查、网络命名空间/设备数据路径、实际 rp_filter/NAT/MTU、DNS、NSS 或吞吐测试。下一步应在隔离实验环境实现这些集成条件，再测真实链顺序、双栈失败路径和本地回滚。

## 与运营商分流项目协调后的补充

2026-10-16 已将本报告和实现发给“运营商分流项目”复核，详细意见归档于 [协调备忘](dwsplit-coordination-20261016.md)。本轮未修改运行源码或重跑测试；以下是后续集成必须满足的约束，尚未实现：

1. **回包仍可能被 dwsplit 恢复为 HPC mark。** HPC 前置链跳过 reply 方向不够；后面的 dwsplit established/related 规则仍会整值恢复连接标记。必须证明该包通过可信入口等 RPDB 选择器走正确的 main 回程，或进入包含并同步所有必要内网路由的 HPC 表；必要时组合两者。不得靠清空 ct mark 破坏原向连接保持。DNAT 前后的目的地址、相关 ICMP、本机 output 和 rp_filter 分开验收。
2. **独立表和不可达默认路由不涵盖全部失败。** 表为空/throw、ip rule 丢失、classifier 重载丢失、隧道退出、stop 和 rollback 都须验证受限流量不会落 main 或 dwsplit 默认。需要由设备本地维持独立阻断保护，并定义撤销顺序；不能只依赖 NAS 或标记本身。
3. **委派不加 HPC 位只是必要条件。** 其他组件的任意非零 packet mark 同样会让 dwsplit 跳过分类；已有 dwsplit ct mark 的连接不得因新应用策略被重选。后续组合测试须包含其他 mark 写入方和旧连接。

双方建议先保持 dwsplit 1.4.4 不改：HPC 管策略与计划，dwsplit 管原有运营商/WAN/应急资源；未来由一个设备侧协调入口序列化发布，各适配器只写自己的资源。完整 masked-mark 迁移作为独立版本设计，不默认纳入兼容补丁。上述建议不构成现网部署或执行器已完成的证明。
