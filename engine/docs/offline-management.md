# 统一离线管理工作台（阶段 A）

2026-10-17。本轮把统一策略配置和管理入口落在现有 Go 项目，新增 `hpc-manage`。页面、API 与 CLI 共用 `internal/policy` 的模型、校验、编译和解释。

## 使用

```sh
make GO=/path/to/go build
./bin/hpc-manage --state-dir /tmp/hpc-my-new-draft --listen 127.0.0.1:18263
```

状态目录必须不存在且其父目录已存在。首次运行使用文档地址、虚构接口和凭据引用的示例配置。也可用 `--config examples/management.yaml` 显式指定初始配置。再次打开同一草稿时加 `--resume`；两个进程不能同时打开同一目录。关闭前台服务使用 Ctrl-C。

页面地址为 <http://127.0.0.1:18263>。只接受回环 IP 与显式非生产端口；不绑定局域网。草稿目录权限 0700，文件 0600；保存采用版本检查和原子替换。配置校验失败也允许保存离线草稿，错误会随草稿返回。下载导出包含已保存版本，未保存的编辑需先保存。

## 页面与统一配置

| 入口 | 本轮能力 |
| --- | --- |
| 来源范围 | IPv4/IPv6 网段、VLAN 元数据、显式包含关系 |
| 应用目录 | 精确域名、后缀、排除、IP/ASN、来源和覆盖说明；复用 SDWAN 8 项预设 |
| 出口与线路 | 分开编辑逻辑出口、物理承载和软件协议节点；凭据只接受 `secret://` 引用 |
| 线路组 | 固定、手动、优先级故障切换、国内委派；保留成员、选中项和明确失败动作 |
| 业务规则 | 来源 AND 地址族 AND 目标条件；目标条件之间 OR；按优先级首次匹配 |
| DNS 规划 | 国内默认上游、受管后缀、软件解析端点、本地 A/PTR、缓存和能力要求 |
| 校验与预览 | 共享业务编译结果；DNS、sing-box、carrier 输出携带相同配置/计划摘要 |
| 策略解释 | 显式来源、目标和域名；未知/合成健康/失败/过期快照；不发 DNS 查询或探测 |
| 导入导出/全文 | PolicyBundle YAML/JSON 全字段无损往返；高级 JSON 编辑保留未由表单暴露的字段 |

`management` 为可选扩展；旧 PolicyBundle 继续可用。`management.default_group` 是规划引用，实际兜底仍由显式的业务规则与组失败动作决定，不会自动生成或覆盖兜底规则。

## 三类离线产物

- DNS：契约为 `homelab.dns-preview/v1alpha1`。只对统一 IPv4、后缀转发和明确本地记录生成 AGH v0.107.79 的受限片段。端点未知输出 symbolic_only；来源限定、精确域名、排除、不同解析器父子域排序及动态关联要求输出 unsupported；本地域冲突、严格模式与兜底冲突输出 invalid。片段未写入 AGH，未验证运行行为。
- sing-box：`hpc.sing-box-intent/v1alpha1`，目前 intent_only。保留软件节点、完整组和规则 AST，不经旧单条件规则格式降级；尚未生成或检查实际核心配置。
- carrier：`carrier.intent/v1alpha1`，目前 intent_only。保留承载、出口、规则与资源契约，不分配 mark/table/hook，不生成执行命令。原 dwsplit 委派解释和源码兼容检查继续复用。

三者均固定 offline、can_apply=false、observed_state=unknown；摘要仅证明同一配置来源，不能证明真实装载或出口。

## 旧配置与 WireGuard

旧 SDWAN v1 导入当前只作保守迁移检查：完整保留已知字段、规则顺序、manual 成员和 direct/block 默认，返回 retained_only、lossless=false，不能直接采用为 PolicyBundle。实际转换还需要显式来源范围、部署节点、承载和无损适配器。未知字段拒绝，不静默丢弃。

WireGuard 引用模式只接受一个 Interface 和 Peer。私钥、公钥和可选 PSK 均使用 `secret://` 引用，保留地址、AllowedIPs、MTU、监听端口及 Keepalive；DNS 只作展示。输出软件节点规划，不把用户态 endpoint 假装成现有内核接口，不读取引用内容。含脚本、多个 Peer 或明文凭据的输入拒绝且不回显原文。

应用预设源自 SDWAN，许可证见 [sdwan-MIT.txt](licenses/sdwan-MIT.txt)。目录检查日期沿用 2026-10-12，不代表完整识别某应用、真实出口地区或进程身份。

## 边界与检查

管理服务不导入执行器/设备传输模块，无 apply/start/confirm/select 执行端点；实际出口、健康、安装版本和 NSS 始终未知。保存只写本机专用草稿，不修改旧项目运行文件。原执行器仍受已有隔离实验边界约束。

```sh
make GO=/path/to/go check
make test-management-ui
python3 ../homelab-architecture/phase-a-20261017/verify_local_management.py \
  --url http://127.0.0.1:18263 --allow-draft-write
```

最后一项只对新建文档示例草稿运行，临时保存后恢复原稿。详细验收与三方契约见阶段 A 文档。真实发布、统一运行状态、动态 DNS 证据、实际协议核心适配与组合恢复属于后续离线执行阶段。
