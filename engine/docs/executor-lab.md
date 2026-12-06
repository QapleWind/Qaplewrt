# 本地实验执行器 hpc-lab

`hpc-lab` 是可运行的 Go 实验执行器，后端只有本地 JSON 模拟设备状态。它用现有控制器配置、固定 dwsplit 源码契约和合成环境，实际运行预检、分阶段应用、确认、本地超时回滚与故障演练。所有 `can_apply` 固定为 false；没有真实 nftables/netlink、SSH、路由器 API 或 shell 执行后端。

## 先运行一次完整演练

```sh
cd /Volumes/WDelement/sdwan/homelab-policy-controller
make GO=/path/to/go lab-demo
```

该命令构建 `bin/hpc` 和 `bin/hpc-lab`，在新建的 `/tmp/hpc-lab-demo.XXXXXX/` 下保存八个互相隔离的模拟设备目录，输出 JSON 报告。不会覆写已有模拟状态，不会操作现网。示例采用固定模型时钟 `2026-10-16T10:00:20+08:00` 回放；这不表示当前线路健康。

已实际运行的 [八场报告](../examples/executor-demo.json) 和 [验证记录](verification.md) 可直接查看。报告中被阻断结果的 interface 字段表示 RPDB 曾选中的候选出口，用来解释为什么阻断，不是实际观察到的出站接口；本轮没有发送任何业务包。

| 演练 | 预期结果 |
| --- | --- |
| 正常应用并确认 | confirmed；新连接走 wg-demo-us1，回复经 main 返回 lan-demo |
| 未确认超时 | rolled_back_protected；第一版无旧策略时保留保护并阻断受限范围 |
| 准备中断 | 新进程加载状态后 tick 恢复到最后确认快照，保留保护 |
| HPC 表为空 | RPDB 可能继续查 main，独立保护阻断错误直连 |
| HPC 规则缺失 | 独立保护阻断 main 回落 |
| 隧道退出 | 表中的 unreachable 默认路由阻断 |
| 分类器丢失 | dwsplit 可重新分类，但保护独立于 mark，阻断 WAN 直连 |
| 所有 HPC 资源连同保护丢失 | 明确返回 unsafe_unprotected_fallback，不伪称仍有保障 |

## 手动体验事务

以下路径只保存实验 JSON；所有地址、接口、资源租约都是示例。

```sh
TASK_LAB_DIR=$(mktemp -d /tmp/hpc-lab-manual.XXXXXX)

./bin/hpc-lab init --state-dir "$TASK_LAB_DIR" \
  --environment examples/executor-environment.yaml \
  --at 2026-10-16T10:00:20+08:00

./bin/hpc-lab build --state-dir "$TASK_LAB_DIR" \
  --config examples/executor.yaml \
  --dwsplit-source ../openwrt-carrier-routing-dwsplit \
  --health examples/health.yaml --at 2026-10-16T10:00:20+08:00 \
  > "$TASK_LAB_DIR/plan.json"

./bin/hpc-lab apply --state-dir "$TASK_LAB_DIR" \
  --plan "$TASK_LAB_DIR/plan.json" --id demo-01 \
  --at 2026-10-16T10:00:20+08:00

./bin/hpc-lab evaluate --state-dir "$TASK_LAB_DIR" \
  --packet examples/executor-packet.yaml

./bin/hpc-lab confirm --state-dir "$TASK_LAB_DIR" --id demo-01 \
  --at 2026-10-16T10:00:30+08:00
```

若要体验超时，在新的实验目录重复 init/build/apply，随后执行：

```sh
./bin/hpc-lab tick --state-dir "$TASK_LAB_DIR" \
  --at 2026-10-16T10:01:21+08:00
```

`tick` 为确定性逻辑时钟步进。`watch --state-dir DIR --duration 30s --poll 250ms` 则以真实 UTC 时钟运行一个有界本地看门狗；watch 不接受 `--at`。环境租约、计划和待确认截止时间必须与实际时钟一致，历史示例通常会立即过期。测试中另有一个真实 1 秒确认窗口、1.5 秒看门狗用例，证明无需控制器再次调用也能触发本地模型回滚。

## 实现结构

```mermaid
flowchart LR
    C[控制器离线配置与源码检查] --> P[模拟专用计划]
    P --> V[身份 / 基线 / 租约 / 所有权预检]
    V --> G[先保存快照并安装保护]
    G --> R[准备路由表和有范围的规则]
    R --> A[切换模拟分类器]
    A --> W[等待确认]
    W -->|校验并确认| L[保存最后确认快照]
    G -->|失败或中断| B[恢复快照并保留保护]
    R -->|失败或中断| B
    W -->|超时| B
    B -->|身份或所有权不明| M[needs_local_recovery]
```

- `internal/executor/build.go`：将控制器中间表示收窄为显式 IPv4 静态 CIDR 操作；保留上游发布阻塞项和健康证据，绑定模拟节点、boot、源摘要、基线代次与租约。
- `execute.go`：真实执行本地模型事务，保存日志、last-known-good、确认截止时间，提供 idempotency、confirm、rollback、tick 和 watch。
- `store.go` / `lock_unix.go`：本地非阻塞 flock，临时文件写入、fsync、rename 及目录同步；JSON 校验摘要用于误改检测，不能替代认证或签名。
- `route.go`：有限 IPv4 TCP/UDP 转发参考模型，展示原向/回复方向、调用方声明的 DNAT 后目的地址、dwsplit 恢复、RPDB 查表及保护结论。
- `demo.go`：只对 JSON 模型注入故障；生产命令 apply 不提供任意故障操作或命令执行接口。

实验计划是 `hpc.lab-plan/v1alpha1`、`mode: simulation`，与控制器 `hpc.plan/v1alpha1` 分离。直接给 hpc-lab apply 输入控制器计划、真实模式或未知命令会拒绝。它没有把原来 can_apply=false 的计划变成可写设备的计划。

## 所有权和事务约束

预检校验节点、boot ID、环境摘要、基线摘要/代次、lease ID、fencing token、计划有效期、确认窗口和资源完整性。相同事务 ID 和相同计划重复请求返回原回执；不同计划复用事务 ID 被拒绝。已有待确认事务、基线漂移、历史超过 20 条或容量超限时不开始新事务。

允许操作只有 guard/table/rule/classifier 四种。严格限定 HPC 模拟命名空间、已分配表/mark/规则范围、可信 LAN 入接口和源网段；禁止改 dwsplit/system/other-modules 所有的资源。表必须有已声明内网回程路由与 unreachable 默认路由，出口须符合固定成员绑定。guard 必须先于 table/rule/classifier，不能提交不完整的表与规则依赖。

失败/显式回滚/确认超时恢复最后确认的 HPC 快照，保持当前其他所有者资源，保留所有已登记保护。第一次应用没有旧 HPC 状态时，回滚后受限范围仍被保护而非重新直连。准备中断的状态由下一次 tick/watch 立即恢复。lease/fencing/boot 变化时拒绝过期回滚写入，进入 needs_local_recovery；保护 ID 被别的所有者占用也不覆盖。

每个 state-dir 是一个独立模拟世界。这里的文件锁不能直接当作真实 QHora 上跨 dwsplit/Agent/其他组件的协调锁；真实模块锁顺序和共同入口尚未实现。

## 回程和严格失败的验证边界

模型明确允许 dwsplit 在回复方向整值恢复 HPC ct mark。HPC 的 RPDB 规则同时限制 LAN 入接口与已知源网段，使 WAN 回包在给定 DNAT 目的地址后查 main 回程；HPC 表也包含内网路由。若故意破坏选择器与回程路由，独立返回路径保护阻断错误出站。这个结果不证明真实 DNAT、rp_filter、内核 hook 或 NSS 已经兼容。

严格保护按完整有序源/目标规则判定，包含客户端委派例外，独立于 packet mark 与分类器。它的允许出口集合不随单次健康选择变化；健康从未知恢复后不会留下永久的瞬时“全组失败”阻断。接口掉线时 unreachable 兜底负责阻断；表/规则/分类器丢失时，独立保护负责阻断错误 WAN。

如果保护和分类器等全部被清除，模型报告 unsafe_unprotected_fallback。tick 可根据本地保护登记恢复自己的保护，但存在恢复前窗口；不能由此声称真实 fw4 全局重载期间无泄漏。真实设备需独立验证保护持久性、原子切换与本地恢复。

## 当前限制

- 只支持显式 IPv4 静态 CIDR 的 TCP/UDP 转发。域名/动态 DNS 集合、ASN/地区分类、IPv6、本机 output、ICMP 和 related 子连接不在首版执行范围；不静默冒充已支持。
- conntrack、接口状态、健康和 DNAT 结果来自合成输入，没有读取真实流。保留已知 HPC ct 编码并覆盖 state-new 重传；不承诺未知/历史/related 连接身份识别。
- 原有 dwsplit 连接不会被重新选到 HPC 出口，但新严格范围可能阻断原来走 WAN 的旧连接。正常变更中对旧委派连接的无扰保留，需要后续加入可信连接身份/代次；首版优先保守阻断。
- 内网和明确的 endpoint 是源环境中列出的保护例外。对于这些流量带有 HPC ct 编码的矛盾输入会报告 unsupported，不假装解决外层隧道递归。
- 保留旧路由/编码和历史保护，没有释放旧 guard/回收编码的接口。显式缩小或撤销严格范围可能仍受历史保护约束；这是尚未实现的受控撤销流程。
- 其他 WireGuard 的 pref/table 仅作为合成占用资源保留，不模拟其真实选择器或流量。示例中的 89/51821 来自历史盘点线索，不能当作当前设备事实。
- 没有部署、TLS/鉴权、设备适配器、真实网络命名空间、nft 语法、NAT、DNS、NSS 或吞吐验收。所有模拟文件均可由操作系统清理，不能充当路由器本地持久保护。

后续真实执行器应复用事务/契约，另行实现结构化设备适配器、只读能力与资源盘点、真实持久快照和故障保护，并在隔离 Linux/备用设备上验证；不通过删除 offline/blocker 开关把此模拟后端升级为现网执行器。
