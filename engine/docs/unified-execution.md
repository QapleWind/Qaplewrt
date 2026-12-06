# Go 与 dwsplit 统一执行入口：隔离原型

2026-10-16，已实现并运行 **dwsplit-exec**。Go 编译结果、严格策略写入和 dwsplit 生命周期现在通过同一个实验入口执行。没有连接、扫描或修改现网，未安装生产设备服务。入口只在无网卡临时 Linux VM 内创建拓扑，持久服务只能按同一次启动的自有检查点重新打开该拓扑，不能选择设备或任意已有 namespace。

## 合并了哪些运行逻辑

- Go 保留 YAML、校验、编译、解释、差异和发布意图。
- cmd/dwsplit-exec 提供有界 JSON Lines 会话，处理发布、确认、回滚、状态以及 dwsplit 生命周期动作。
- internal/netnslab 复用真实 nft/ip 实验适配器，增加多版发布、代次、当前请求幂等、上一确认快照恢复和共享锁。新发布时重新检查所选成员证据时效，过期缓存要求重新编译。
- dwsplit 项目的 integration/hpc/isolated-bridge.sh 是规范桥接文件，Go 内嵌审查副本。make unified-source-check 核对双方一致及原七文件指纹。
- 桥接执行原 start_service、nft_setup、load_sets、setup_routes、refresh_routes、emergency_apply、emergency_restore、stop_service 函数。Go 没有重新实现运营商集合、表 100–105、WAN 回落或表 100 的 TUN 默认出口。

原 1.4.4 基线及构建脚本未改。实验集成放在独立目录，不会随现有包自动装入固件。运行入口已在隔离版合并，并新增[真实 OpenWrt 服务接管与进程外持久看门狗](openwrt-service.md)。生产安装包与目标设备接管未开放。

## 协调与所有权

| 资源/职责 | 负责人 |
| --- | --- |
| 运营商/国内集合、mark 100–105、表 100–105、WAN 回落及 TUN 默认出口 | 原 dwsplit 函数 |
| HPC mask ff00、表 200/201、pref 10000/10001、前置分类和严格阻断 | 统一入口中的 HPC 适配器；这些编号只属合成实验 |
| 发布串行化、代次、读回、期限、旧版恢复、维护事件 | dwsplit-exec 协调层 |

锁顺序固定为 **协调锁 → dwsplit 路由锁**。Go 每次写入持有私有 coordinator.lock，并以 FD 3 传给桥接。桥接检查 namespace、启动互锁、FD 路径及锁确被持有；原函数再获取自身路由锁。Go 不持有路由锁再调用内部会获取该锁的函数。路由看护及 ifup/ifdown 事件也经同一协调入口。

dwsplit 维护范围由此前实际内核读回登记。缺失规则可以交给原看护修复；新增/修改的未知条目、额外重复规则、其他所有者资源变化会被拒绝。维护后验证 HPC 资源未变，再更新已知 dwsplit 基线，正常维护不会被 HPC 确认误判为外部漂移。

## 发布、回滚与停止

publish 必须提供新事务 ID 和当前 expected_generation。先持久化意图、建立或保留 guard，再准备路由和有来源/入口选择器的 RPDB 规则，最后切换分类器并读回。同一当前 ID/摘要重试不重复写入；不同计划复用 ID、历史 ID或过期代次会拒绝。最多登记 20 个发布 ID。

confirm 按事务 ID 校验内核读回，记录最后确认快照。第二版回滚会恢复第一版分类器/路由/规则，并保留保护与既有连接编码。新连接使用恢复的策略，仍有效的旧连接保持原 mark，不做 conntrack 全局清理。旧 guard/编码暂没有受控回收流程。

本地 worker 在 stdin 无输入时仍推进确认期限，并每秒调用有界 dwsplit 路由看护。空闲看护不改变内核时不增加代次。维护动作不自动确认策略，也不延长确认期限。

stop 禁用 HPC 分类/路由并调用原 dwsplit 停止函数，保留严格 guard。start 重建 dwsplit 业务资源，但严格流量继续阻断，直到新的显式发布，不自动复活旧计划。未知所有权或维护中途失败需要本地恢复，不盲目覆盖。单批 nft 表替换具原子性；nft/ip/文件及原多表维护之间没有全局原子事务。

## 可运行会话

下面命令只能在声明用途、根 namespace 只有 lo 的一次性 Linux VM 内运行，普通主机会拒绝。--synthetic-fixture 仅对 illustrative_only=true、lifecycle=lab 配置生效，显式刷新示例租约和健康时间戳并保留成员状态，不是现网健康证据。

    /dwsplit-exec session \
      --state-dir /tmp/unified-session-new \
      --config /work/examples/executor.yaml \
      --environment /work/examples/executor-environment.yaml \
      --health /work/examples/health.yaml \
      --dwsplit-source /work/internal/policy/testdata/dwsplit-1.4.4 \
      --synthetic-fixture --duration 2m \
      < /work/examples/unified-session.jsonl

首次输出 ready，包含控制器 blocker、编译摘要、实验状态和代次。输入每行一个 JSON 对象，未知字段/动作拒绝：

    {"action":"publish","id":"example-v1","expected_generation":0}
    {"action":"confirm","id":"example-v1"}
    {"action":"reloadsets","expected_generation":1}
    {"action":"status"}

动作集合：compile、publish、confirm、rollback、status、start、stop、refresh、ifup、ifdown、reloadsets、proxy-on、proxy-off、emergency、restore、watch-once。发布/维护需要当前代次，确认/回滚需要当前事务 ID。修改本地 YAML/健康文件后先 compile，成功才替换缓存计划。编译失败保留原可检查计划，不产生写入。

默认会话 2 分钟，允许 1 秒至 10 分钟，租约须覆盖整个会话。EOF/退出会回滚未确认事务，并销毁自己创建的全部 namespace；确认后的资源也只在会话期间存在。closed.cleaned_up=true 表示清理成功。须检查每条响应的 error、state.phase，不能仅凭进程退出码判断请求成功。

私有目录保留 journal.json、命令审计、内核期望读回、实际 dwsplit 状态/签名和日志。控制器 blocker 及 can_apply=false 保留，不构成设备部署授权。

## 验收与复现

见[隔离内核日志](unified-tests-20261016.log)及[验证记录](verification.md)。覆盖原函数生命周期、TUN 默认出口、模拟 netifd 事件、应急恢复、跨版本新/旧连接与回滚、共享锁、看护修复、所有权冲突、JSON 命令流程和控制器无输入时的超时回滚，同时重跑原 dwsplit 32 项回归。

    make GO=/path/to/go kernel-test-binary
    make unified-source-check
    python3 tools/pack_kernel_initramfs.py --root /path/to/prepared-alpine-root \
      --test-binary build/netnslab.test-linux-arm64 \
      --entry-binary build/dwsplit-exec-linux-arm64 \
      --output /tmp/unified-initramfs.gz

完整无网卡 VM 准备步骤见[内核实验文档](kernel-lab.md)。KERNEL_ARCH=amd64 可交叉构建另一架构，实际内核运行采用 ARM64。

## 当前边界

本页早期会话测试的 UCI/ubus/jsonfilter/procd/cron 是合成平台夹具；后续服务测试使用真实 OpenWrt procd/ubus/UCI/rc.common，接口状态与原核心桥接仍是合成夹具。nft/ip、原写入函数、conntrack 和报文是真实内核操作。没有自动下载、实际运营商探测或真实隧道。ifup/ifdown 模拟平台事件，不代表物理 WAN 或 WireGuard underlay 验收。

if_proxy 仍检查本机接口存在性，表 100 承接未命中国内集合的 IPv4，没有变为精确国家识别或隧道健康证明。严格业务不沿用其 WAN 回落/应急动作。

已增加独立持久看门狗、同启动内进程恢复和真实 OpenWrt procd 覆盖层，见[服务说明](openwrt-service.md)。整机重启自动重建、生产认证/租约服务、旧保护撤销、实际 TCP/ICMP/related/IPv6、fw4 全量重载、真实端口映射或 NSS 验收。健康来自声明快照，已安装策略没有持续真实线路探测。所有保护被外部清除时，已验证会出现 WAN 回落，不能承诺全局 flush 期间零泄漏。现网当前版本、能力和资源占用均未读取。
