# 离线原型语义与验收范围

## 数据输入

运行时只读取用户给定的本地文件。PolicyBundle 与 HealthSnapshot 均拒绝未知字段、重复键、多个 YAML 文档、anchors/aliases、merge、隐式 bool/string 类型转换；不接受 URL 规则源。字段语义由 `internal/policy/validate.go` 执行。结构 schema 不代替引用、冲突和资源校验。

配置/快照上限 4 MiB，计划读取上限 32 MiB；单序列最多 20,000 项，策略/应用各最多 2,000，域名条目合计最多 1,000，目的前缀合计最多 10,000，源范围展开最多 10,000 前缀及 40 层。诊断最多保留 2,000 条后提示截断，校验错误状态仍保留。这些是原型输入限制，不是设备容量承诺。

所有 ID 在本实体类型内唯一，采用 `[a-z][a-z0-9_-]{0,62}`。域名转为 IDNA ASCII，前缀掩去 host bits；实体按 ID、规则按 `(priority, id)`、主备按 `(priority, egress)` 规范化。非空列表的原始顺序不参与出口选择；IPv4 映射 IPv6 地址和带 zone 的地址被拒绝，避免地址族歧义。

`source_scopes.includes` 是对文档模型的显式扩展；VLAN 标签仅为元数据。跨三层客户端身份只用输入的源 IP 匹配前缀，不通过 MAC 或 VLAN 数字推定。未知的 IPv4/IPv6 源范围分别诊断；已知 IPv4 范围不自动代表 IPv6 已配置。

## 目的证据与冲突

匹配表达式：`source AND address_family AND (application OR cidr OR asn OR region OR carrier)`。`any_destination` 与其余目的条件互斥。未指定协议族表示双栈，编译时要求分别有源范围。

应用域名排除项对自身及子域生效。它不否定独立静态 CIDR/ASN 命中；因此即使调用方输入排除域名，独立 CIDR 证据仍可能选中该应用。计划保留这一语义并指出不能无损映射为共享 DNS 地址集合。精确域名也保留为精确谓词，不直接误写成 dnsmasq 后缀规则。

`--domain` 是调用方声明的假设，不是 DNS 观测。`--destination` 与 `--domain` 同时提供时，不验证二者解析关系；输出始终提示这一限制。仅提供目的 IP 不会自动查询或反查域名，也不会模拟一个不存在的动态 DNS 集合。域名未识别的流量保留默认行为，而不是声称全部应用均受覆盖。

数据集通过本地 YAML 的 `data_sets` 导入。每个数据集要求非空 entries、source、version、license；同一前缀的冲突元数据在同一/不同数据集中均被拒绝。最长前缀选中的条目提供整体元数据，不从较宽前缀隐式继承标签。数据集内容与摘要进入编译计划。未实现 ASN 在线查询、GeoIP 下载或规则源定时刷新。

相同优先级的不同出口组，如果源或目标互斥性无法证明，拒绝配置。静态前缀可证明互斥；动态域名/ASN 条件保守视为可能重叠。相同出口组允许重叠。未知子源范围保持不确定性，不用已知的其他 VLAN 填补。

## 出口与健康

新增 `physical_wan` 表达有明确接口和 underlay 的物理 WAN。它与软件出口共用优先级/健康候选筛选，可进入 `priority_failover` 组；不通过伪造 WireGuard 或软件代理类型表示直连。Docker 实验适配器编译允许成员列表，实际可用性由设备本地探测。禁用成员和手动选择仍沿用同一个策略解释器。

固定/委派组只有一个成员；主备组只能含 WireGuard 成员，优先级须互异。默认不允许跨组、跨地区或直连回退。`fail_action: legacy_default` 必须同时 `allow_direct_fallback: true`。WireGuard 不允许 `preserve_existing_behavior` 模糊兜底。

主备模拟要求 `enabled`、接口、underlay 接口、明确协议族，以及新鲜 `healthy` 快照。`endpoint_secret_ref` 仅记录引用，不打开任何凭据；缺少引用仍列为编译阻塞项。所选成员的 endpoint/接口/地区、回程和路径均未被实测验证。

HealthSnapshot 的 freshness 相对于文件内 `evaluated_at` 计算，不读取实时钟；age 在 `[0, max_age_seconds]` 才有效。未来 observed_at 与过期状态降为 unknown。快照只重放状态，不实现主动探测、失败计数、迟滞或恢复调度；PolicyBundle.health 中这些参数仅保留为未来执行契约。

`delegated` / `legacy_default` 为外部所有者控制的行为占位，不受 WireGuard `enabled` 与健康筛选影响。返回 `delegate_dwsplit` 不声称 dwsplit 存活或已选择某 WAN。未匹配策略返回 `preserve_existing_behavior`；不代表防火墙允许访问。

## 编译、摘要与差异

每个计划都固定 `can_apply: false`，至少含 `offline_only`、`backend_unimplemented` 两项阻塞。缺少租约、源范围、能力摘要、dwsplit 契约、DNS 路径、出口字段、mark 编码和回滚条件进一步诊断。尚未处理计划有效期、签名、实际 drift、已应用代次和设备验证；不能将配置中自填的 verified 字段当作实机证据。

mark 编码必须非零、唯一且落在显式 mark_mask 内；路由表 ID 不得使用 0/253/254/255；ip rule 范围在主表之前。控制器不会自动分配任何“常见空闲”mark/表/优先级，也不会生成全局 flush。跨组件占用信息未取得，完整无冲突只能在后续实验盘点后确认。

已增加对本地 dwsplit 1.4.4 的源码契约检查，详见 [兼容性审查](dwsplit-compatibility.md)。配置明确声明该版本时，静态资源冲突由 validate/compile 拒绝；通过 `--dwsplit-source` 读取源码后进一步绑定已审查文件摘要。源码匹配不等于部署版本匹配，集成条件和实机验证始终保留为阻塞项。

计划摘要为其紧凑 JSON（digest 字段为空字符串时）的 SHA-256；配置摘要覆盖规范化配置。没有生成时间，重复输入和列表重排产生相同摘要。摘要用于可重复性与误改检测，不是来源认证或数字签名。

diff 比较两份经摘要检查的离线计划的 `(kind,id)`、owner 和 desired，输出资源变更。配置版本/摘要会在 from/to 摘要体现；仅改版本而不改资源，资源差异可为空。它不表示设备差异或后端执行顺序。

## 测试对应方案

| 文档用例 | 当前离线验证 |
| --- | --- |
| T01 | 严格结构、字段类型、ID、引用、域名、CIDR；恶意字符串拒绝 |
| T02 | 精确/后缀/排除/IDNA、客户端覆盖、协议族与同优先级冲突；动态交叠保守拒绝 |
| T03 | 重复编译、列表重排摘要相同；空差异；更新差异；摘要篡改拒绝 |
| T04 | mark 编码冲突/保留表拒绝；租约/能力缺项阻塞；不执行基线盘点 |
| T14 / T23 | 双栈选择、IPv6 成员缺失、全组失败、未知/过期快照时模拟 block |
| T28 / T29 | 输入容量、诊断上限、严格解析 fuzz、发布/在线观测/全局 flush 开关拒绝 |

未执行 T05–T30 中涉及设备、DNS 时序、实际故障、NAT/路由、NSS、性能、发布、回滚或 Agent 的实验。离线 block 是决策意图，不是实机防泄露证明。
