# HPC 与 dwsplit 离线协调结论

2026-10-16，范围：阅读 HPC docs/dwsplit-compatibility.md、dwsplit.go、dwsplit_test.go、相关校验和本地 dwsplit 1.4.4 源码。7文件当前摘要与HPC profile逐项匹配。本轮没有重跑148/32项测试，没有连接/扫描现网，没有编辑任一项目源码/fixture、构建/推送/部署。历史现场1.4.2及pref89/table51821仅作为未来资源盘点线索，非本轮已核实事实。

## 审查结论与待补项
现有conditional、can_apply=false以及“不等于掩码兼容”的表述正确。源码确有前置非零mark保留、output探测覆盖、ct state new不恢复、按整值选择路由表、路由与集合生命周期归属等行为。有限解释器是固定规则参考模型，不替代内核、RPDB、NAT、NSS或多链路径测试。

P0：回包不能仅靠HPC不恢复来避免出错。dwsplit对established/related会无方向限制地整值恢复HPC ctmark，所以WAN回包即使被HPC前置链跳过，随后仍会带HPC mark。需明确二选一契约：A HPC表包含并同步所有必要LAN/内部/回程路由，确保解NAT后目标返回LAN；B HPC RPDB按可信入口/方向相关selector限制选表，回包经已确认main回程路由，且处理所有其余mark消费者。不能清空ctmark破坏原向保持。内核PREROUTING的前置分类早于DNAT，必须验证解NAT前后的目的地址、RPDB选择和rp_filter；本机服务output另列。

P0：严格失败要防RPDB fallthrough。HPC表为空/缺默认、throw路由、隧道消失、iprule删除、classifier被fw4 reload清理、服务停止/回滚都可能让业务落main或dwsplit默认。独立资源只解决竞争，不解决fail-closed。至少持久不可达兜底与独立受管范围阻断保护，明确软件核心/执行器故障时谁维持保护；不能靠NAS在线才能阻断。更新/回滚应保证严格保护持续存在。

P1：连接保持不等于conntrack state判定或flow身份成立。给HPC有效编码恢复优先于新策略选择，覆盖UDP未收到回包、TCP SYN重传；委派旧连接ctmark100..104不应被新HPC规则重选；无本项目有效编码的established/related、历史mark、相关ICMP错误/子连接不能无条件拿来当已冻结HPC身份。foreign mark的AND/OR合并后须按mask查表并验证其拥有者；国内委派任意非零foreign mark仍会跳过dwsplit，故“不给HPC位”只是必要条件。

P1：output探测规则命中所有本机到配置探测目标的echo-request，不只服务产生的ping，且会覆盖HPC packet mark。排除探测目标是受限契约，必须说明严格ICMP策略不支持此目标；一般代理/WG外层需要本机及转发两条路径保护。其他base chain可以在accept后继续写mark，离线高位检查不证明没有冲突。

## 最小职责边界
HPC：持有用户意图、规则排序、能力/资源检查、版本化编译/解释/diff、拟议选路及失败动作；当前无执行能力。HPC未来受限执行适配器只拥有独立HPC表/链/规则、严格阻断及本地回滚，不直接刷新dwsplit的100–105表或其集合。
dwsplit：继续拥有inet dwsplit、ct4/cu4/cmcc4/cn4与清单更新、业务100–104、探测105/pref99、启动99–105禁区、WAN事件/5秒看护、可选应急及现有生命周期。国内委派结果仍由它决定，HPC不能把该接口描述为某个确定WAN或严格国家出口。
执行权：建议QHora上一处协调进程/受限入口统一序列化发布，调用两个各自所有权适配器；dwsplit现有watch继续局部维护WAN，协调进程不绕锁竞争修改。HPC仓库负责统一接口规范与HPC适配器，dwsplit仓库负责其能力/状态/生命周期接口的实现，均待后续授权开发。

## 首期能否不改dwsplit
可以保持源码不动，继续做离线契约及隔离实验；可提出“IPv4转发原向、可信来源、非零HPC mark先选/恢复、独立表和失败保护、国内不加HPC位”的受限前置候选。不承诺透明接管本机output、全部QoS或双栈，也不清除live blocker。
若目标扩大到稳定生产协作，优先最小增量不是直接修改mark格式，而是只读能力/所有权/状态接口、版本和集合/路由generation、协调锁/事件及重载对账。只有明确选择统一masked编码架构后，再改packet/ct写入恢复与RPDBmask；这属于新版本迁移，应保留旧连接编码直到排空，不宜混入兼容补丁。

## 契约建议
- 身份：schema_version、adapter_version、source_digest、runtime_config_digest、boot_id、firewall_generation、collection_generation、route_generation；源码profile不是固件证明。
- 能力：IPv4/IPv6、forward/output、direction、remote-next-hop、masked_mark、strict_guard、atomic_nft、route_snapshot、rollback与NSS分别声明supported/unsupported/unverified，不用自填verified布尔替代证据。
- 租约：node/netns/family、所有者、表/链/set、mark mask和值、RPDB优先级/selector、route table、generation、fencing token。过期不等于可自动删除活跃严格保护，也不等于资源可直接抢占；重启先对账。
- 锁：独立部署协调锁，定义取得顺序“协调锁→dwsplit路由锁/适配器锁”；避免持有/var/run/dwsplit.routes.lock再调用内部会获取同锁的refresh_routes/reloadsets造成自锁。现有dwsplit只有局部route锁，不把它当跨组件事务锁。
- 发布：plan基线hash与资源租约校验→准备回程/兜底/保护→准备新表/链→切换新连接→读回→限时confirm；失败恢复上一有效版本。路由逐表更新与nft批处理不是整体原子。确认超时由设备本地处理，控制器失联仍有效。
- 重载：fw4/dwsplit/接口事件分别触发对账；不能仅检查进程或表存在。国内委派依赖dwsplit消失时，决定preserve_existing_behavior还是block必须显式。HPC不得抢占dwsplit表以“修复”。
- 生命周期：仅删除自有资源，保留仍被旧连接引用的编码/表；严格保护撤销需明确意图与顺序。

## 共享fixture与验收
继续共享固定7文件摘要+不可变副本；约定来源版本、规则输出与事件trace fixture。优先增加组合路径输入/输出数据：原向首包/重传/无回复UDP；应答在dwsplit重新恢复HPCmark；DNAT/端口映射/本机output；既有委派ctmark+新HPC规则；foreignmark先后写入及同hook顺序；探测105覆盖；表为空/throw/隧道消失/规则缺失；dwsplit stop/reload/emergency与fw4 reload；恢复超时、控制器断联、旧generation申请；IPv6与未识别来源。
模型应明确CT original/reply方向、接口、地址翻译前后、路由查表结果与终止动作，不能只比较mark数字。之后在隔离Linux内核环境验证nft语法、RPDB、NAT及拒绝路径；NSS最终单独上真实QHora验收，当前无授权。

## 下一轮本地优先顺序
P0 HPC：把回包路径和fail-closed生命周期加入required_integration及离线路由模型；保持can_apply=false，不生成可误执行的命令。
P0 dwsplit：整理只读能力/生命周期规格与对应fixture预期，不修改运行实现；确认回程/探测/停止语义。
P1 双方：确定契约schema、租约与锁顺序，隔离内核集成测试计划及资源失效矩阵；用户决定后再开发唯一协调入口。
P2：output、双栈、远端SDWAN策略身份及旧连接迁移，然后再安排硬件加速验证。

需用户后续选择：首版范围是否仅IPv4转发；未来执行协调入口由哪个项目/服务承载；严格业务的故障动作与保护撤销语义；是否另立masked-mark迁移版本。以上均不构成本轮现网执行授权。


## 协调记录与本轮交付

用户在“开发 Go 控制器离线原型”要求与“运营商分流项目”沟通配合。本文保存后者的本地审查备忘；HPC 已回传接受上述职责边界、P0 回包/严格失败条件和先不改 dwsplit 的方向。

“运营商分流项目”随后明确回复“确认，无异议”，确认首期保持 1.4.4 源码不变、优先验证回包路径和失败阻断、继续 can_apply=false；后续执行器开发及现网部署另行确定。确认回合为 `01a142cc-13ee-7cf2-a31d-e121672ccc62`。

双方聊天 ID：HPC `01a140ca-04be-7b21-9392-687e2ec59bdf`；运营商分流项目 `01a10348-4f8f-7641-a4b7-ded9016f8c82`。

本轮仅协调并归档文档，没有实现执行器、修改运行源码或新增测试。148 项 Go 测试/子测试和 32 项 dwsplit 回归的结果引用上一轮验证记录，本轮未重跑。下一轮所列工作为建议顺序，尚未实现；首版范围、协调入口承载、故障动作及掩码迁移仍须在后续实施任务中确定。

历史现场资料只作为盘点线索；所有计划继续 `can_apply: false`，本轮没有连接、扫描、修改现网或部署。

## 后续开发记录

用户随后要求开发执行器试验。HPC 已新增独立 `hpc-lab`，以本地 JSON 资源运行事务和回程/严格失败参考模型，见 [实验执行器说明](executor-lab.md)。这是离线模型实现，不是设备适配器；此前协调回合未实现执行器的描述保留为该回合记录。dwsplit 原运行源码、资源所有权和现网约束继续保持。

## 本轮后续调整：合并执行入口

用户指出已有策略写入和 TUN 出口可能重复后，双方再次只读核对并确认：Go 保留 YAML、校验、编译、解释；设备端复用并扩展 dwsplit 的执行与生命周期，避免两个常驻服务竞争写规则。if_proxy 仅检查本机接口存在性；表 100 的 WAN 回落不能用于严格代理失败动作。详细方向见 [统一执行](unified-execution.md)，真实但受限的底层实验见 [内核实验](kernel-lab.md)。没有修改 dwsplit 源码/设备，尚未完成运行入口或发行包合并。

## 再后续：隔离统一入口已实现

用户明确授权合并后，已实现 dwsplit-exec 及 dwsplit 侧 integration/hpc 桥接，原 1.4.4 七文件基线保持不变。对方确认本轮只读，并重申协调锁→路由锁、严格保护先建和按所有权清理。现已通过真实原函数生命周期与报文、TUN/应急、接口事件、停止保护、多版回滚、看护与统一 CLI 验收。详见 [实现与协议](unified-execution.md)、[验收](verification.md)。这是隔离运行入口合并，生产 OpenWrt 接管/发行包尚未合并；没有现网操作。
