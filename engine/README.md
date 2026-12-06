# Homelab Policy Controller（HPC）

Go 控制器 v0.1.0 离线原型，依据 2026-10-16《Homelab Go 策略控制器——需求与技术方案》的阶段 1 实现。读取本地 YAML，校验策略，编译结构化计划，解释新连接的预期选择，比较两个计划的资源差异。

**管理/策略命令没有生产设备连接、DNS 查询、健康探测、SSH 或真实发布能力。** 控制器计划固定 `mode: offline`、`can_apply: false`，配置必须保持只读和发布关闭。新增的 `hpc-lab` 只对本地 JSON 模型运行应用/确认/回滚，模拟计划固定 `mode: simulation`、`can_apply: false`。开发未连接、扫描或修改现网。

## 快速开始

新增[统一离线管理工作台 hpc-manage](docs/offline-management.md)：在浏览器中编辑来源、应用、软件节点、线路组、规则与 DNS 草稿，支持共享校验、离线预览、解释和 YAML/JSON 导入导出。仅监听本机回环地址，保存到独立本地草稿目录；发布与执行关闭。

已增加 [实验执行器 hpc-lab](docs/executor-lab.md)：运行 `make GO=/path/to/go lab-demo`，可看到正常确认、超时/中断回滚、回包路由及资源失效保护的八种离线演练。它没有真实设备写入后端。

已实现[复用 dwsplit 原核心函数的统一实验入口 dwsplit-exec](docs/unified-execution.md)，把 Go 编译/发布/确认/回滚与集合、路由、TUN 出口、接口事件和应急生命周期串行执行。它只在无网卡临时虚拟机的新建命名空间内写入真实 nftables 和路由；已有实际报文与命令流程测试，不提供现网部署入口。

新增[OpenWrt 服务接管与独立持久看门狗](docs/openwrt-service.md)：真实 procd 分别管理主进程和恢复进程，事务期限落盘，主服务停止仍保留严格保护；默认禁用，只在隔离虚拟机开放。整机重启自动重建及生产部署仍未开放。

新增[真实组件执行与组合恢复 hpc-agent](docs/component-execution.md)：复用 dwsplit，联动实际 sing-box 和 AdGuardHome，在同一无网卡 VM 内验证配置、TCP 报文、DNS 及中断恢复。支持文档列出的静态与动态 IPv4 实验配置和无凭据出口，生产发布仍关闭。

新增[动态 DNS 与观测线路自动切换](docs/dynamic-dns-failover.md)：在受限 DNS 前置中保留来源和剩余 TTL，内核确认后答复；实际探测、主备切换、等待期、旧连接保持和失效阻断共享同一协调入口。仍限定无网卡隔离 VM，生产接线未开放。

新增 [Docker all-in-one 隔离部署](../homelab-product/README.md)：`hpc-agent serve --deployment FILE` 复用 HPC 策略，常驻监视配置，通过设备 API 发布到 OpenWrt/Linux；提供 DNS 应答前读回确认、动态集合 TTL、本地 WAN 切换、规则修复和持久回滚。默认实验配置限定在隔离环境。显式的 `single_client_pilot` 支持描述有界的家庭单客户端试点，家庭设备部署仍待验收。Compose 不再运行第二套 SD-WAN 策略管理器。

需要 Go 1.26.0 或以上；此次使用 Go 1.26.9 验证。`go.mod` 固定工具链建议和依赖，`vendor/` 带依赖源码及许可证。Makefile 禁止自动下载工具链、模块及校验数据；已安装工具链即可离线构建。

```sh
cd /Volumes/WDelement/sdwan/homelab-policy-controller
make build
make check

./bin/hpc validate --config examples/draft.yaml
./bin/hpc compile --config examples/draft.yaml > /tmp/hpc-draft.plan.json

./bin/hpc explain --config examples/lab.yaml \
  --source 192.0.2.20 --domain api.ai.example.com \
  --health examples/health.yaml
```

若 Go 未在 PATH 中：`make GO=/path/to/go build check`。阶段 A 本机验证使用 `/private/tmp/hpc-phase-a-toolchain/go/bin/go`；该临时路径不是项目依赖。

最后一条命令会模拟命中 `ai-to-us`、选择 `us-ai` / `us-wg-01`、承载 `wan-telecom`。移除 `--health` 后，成员健康状态均为未知，结果为 `block`。这些名称、地址和健康状态均来自示例文件，不是设备发现结果。

## 命令与输出

所有业务命令输出 JSON 到标准输出，错误到标准错误；输出重定向只写调用方指定的本地文件。

| 命令 | 用途 |
| --- | --- |
| `hpc validate --config FILE` | 严格结构、语义、引用及冲突校验；草稿缺少部署事实可仍然有效 |
| `hpc compile --config FILE` | 输出规范化、中间表示计划、SHA-256 摘要、诊断和发布阻塞项 |
| `hpc compat --config FILE --dwsplit-source DIR` | 只读检查本地 dwsplit 源码指纹及 mark、链顺序、路由资源契约 |
| `hpc compile --config FILE --dwsplit-source DIR` | 将本地源码兼容性审查写入计划；已知冲突不产生计划 |
| `hpc compile --config FILE --require-ready` | 同样输出离线计划；有阻塞项返回 1。本原型始终存在离线/后端未实现阻塞项 |
| `hpc explain --config FILE --source IP [--destination IP] [--domain NAME] [--family ipv4\|ipv6] [--health FILE]` | 解释新连接的模拟规则、源范围、证据、组、成员、承载、失败动作和逐步匹配理由 |
| `hpc diff --from OLD.json --to NEW.json` | 验证两个计划摘要，按资源 ID 输出 add/update/remove；不读取设备实际状态 |
| `hpc schema` | 导出严格结构 JSON Schema，另需运行语义校验 |
| `hpc version` | 显示原型版本 |

退出码：0 为命令成功，1 为输入/校验失败或 `--require-ready` 存在阻塞项，2 为命令参数错误。模拟的 `block` 或 `indeterminate` 是成功解释的策略结果，退出码为 0。

`compat` 的退出 0 表示 `conditional`：已审查本地源码与静态资源条件通过，仍需完成输出中的集成条件；不代表可发布或实机验证。`unresolved` / `incompatible` 返回 1。

```sh
./bin/hpc compile --config examples/lab.yaml > /tmp/hpc-v1.json
# 编辑一个本地副本后重新编译；这里用相同输入演示空差异。
./bin/hpc compile --config examples/lab.yaml > /tmp/hpc-v2.json
./bin/hpc diff --from /tmp/hpc-v1.json --to /tmp/hpc-v2.json
```

## 配置与规则语义

- [examples/draft.yaml](examples/draft.yaml) 保留方案第 10.2 节原始草稿，未知源网段、能力和资源租约保持空值。它可以被加载和编译，但包含明确的阻塞项；不把 VLAN 编号推定为子网。
- [examples/lab.yaml](examples/lab.yaml) 使用文档保留地址和虚构接口，演示源范围、客户端覆盖、应用、地址分类及双栈。
- [docs/policy-bundle.schema.json](docs/policy-bundle.schema.json) 由 Go 模型生成；[docs/semantics.md](docs/semantics.md) 说明语义和阶段边界。
- [examples/health.yaml](examples/health.yaml) 是固定时间的合成快照，仅用于可重复回放。它不表示现在线路健康。
- [examples/dwsplit-lab.yaml](examples/dwsplit-lab.yaml) 使用虚构资源租约演示源码兼容检查；不将其中 mark、表号和 hook 作为现网空闲值。

规则按数值较小的 `priority` 先执行，200–999 用于本原型策略；安全边界和已有连接优先级 0/100 留给未来执行平面。活动规则必须 `terminal: true`。同优先级、源范围可能重叠且出口组不同的规则保守报错；动态 DNS/ASN 的目标互斥性无法离线证明时也报冲突，不靠文件顺序决定。

源范围只通过 IPv4/IPv6 前缀和显式 `includes` 展开。存在未知子范围时，已知前缀仍可用于模拟命中；不能确定源是否属于未知范围时返回 `indeterminate`，并阻止声称下层规则一定生效。

域名支持精确、包含根域的标签边界后缀、后缀排除、大小写/尾点/IDNA 规范化。目标条件为 OR，源与协议族条件为 AND；排除项只排除域名证据，不删除显式 CIDR/ASN 证据。ASN、地区和运营商来自 YAML 内嵌且带来源、版本、许可证的 `data_sets`，使用该分类器内最长前缀；缺少数据明确显示不可评估。该最长前缀不改变策略优先级。

`priority_failover` 只在组内、按明确成员优先级选择启用且支持协议族的健康成员；快照缺失、过期、未来时间、unknown/degraded/down/recovering 均不可选。无成员时执行组级 `block` 或明确允许的 `legacy_default`。外部 `delegated` / `legacy_default` 出口只保留既有所有者行为，不推断其实际可用性。

## 已交付与后续边界

当前兼容性：macOS ARM64 已运行测试；Linux ARM64、Linux AMD64 已完成 CGO 禁用的静态交叉构建，尚未在目标 NAS 上运行。运行匹配架构的二进制无需安装 Go；源码构建仍需上述 Go 工具链。NAS 的实际 CPU、系统/内核及容器环境仍待确认。

本地 dwsplit 1.4.4 的 mark、规则链、路由表及生命周期已经源码审查并加入离线测试，见 [兼容性报告](docs/dwsplit-compatibility.md)。生产 OpenWrt/fw4、动态 dnsmasq nftset、WireGuard 和 NSS 仍没有已验证的执行适配器；nftables、AGH 和 sing-box 已有范围受限的隔离执行验证，见上方组件执行文档。`openwrt_pbr_candidate` 等后端字段表示规划意图，不表示已经支持该软件包。fw3/iptables 未实现适配。IPv4/IPv6 已验证策略模拟语义，尚未验证实际双栈路径或防泄露保障。

已与“运营商分流项目”完成本地协调，见 [双方职责与进展](docs/dwsplit-coordination-20261016.md)。HPC 管策略/编译/计划，dwsplit 保留运营商集合与 WAN/应急生命周期。后续已实现 JSON 模拟器和调用原核心函数的统一隔离入口，验证真实内核与报文；生产设备接管尚未启用，没有现网操作。

```sh
make GO=/path/to/go compat-local
make test-dwsplit-local
# 可用 DWSPLIT_SOURCE=/path/to/dwsplit 指向其他本地项目根。
```

普通 `make check` 使用固定源码副本，不依赖 sibling 项目；`compat-local` 检查当前本地源码是否漂移。运行时 `hpc compat` 只读取 7 个文件摘要，不执行 dwsplit 脚本；测试才在命令全部 mock 的临时环境中调用固定源码函数。

已交付严格 YAML、结构 schema、本地数据导入、确定性校验/编译、资源差异、两级模拟解释、发布阻塞诊断、示例和离线测试。`make samples` 可重新生成 schema、计划和解释样本。

最新结果见[本地验证记录](docs/verification.md)，包括竞态检查、go vet、Linux ARM64/AMD64 交叉构建，以及后续隔离内核和 OpenWrt 服务测试。dwsplit 原有 32 项回归与首版解析器 fuzz 的历史记录也保留。实验执行器的 [八场 CLI 演练报告](examples/executor-demo.json) 已保存。

编译结果是有类型的资源意图：应用分类器、静态/动态目标集合、DNS 绑定、展开的源范围、策略规则、出口与资源所有权契约。它不是可执行 nftables/dnsmasq/路由配置，也没有实际应用、已验证状态或性能承诺。资源租约、mark 掩码、源网段、能力、dwsplit 契约、双栈失败保障和本地回滚等仍列为阻塞项。

动态 DNS 首连接/缓存关联与真实组件健康探测已在隔离环境补齐；后续仍需目标固件适配，验证实际双 WAN、回程和 NSS。已有隔离执行与回滚的范围以组件执行和动态 DNS 文档为准；现网部署需另行授权。

依赖选择参考 [Go 官方发布列表](https://go.dev/dl/) 和 [YAML 维护仓库](https://github.com/yaml/go-yaml)；固定版本见 `go.mod`，依赖许可见 [THIRD_PARTY.md](THIRD_PARTY.md)。
