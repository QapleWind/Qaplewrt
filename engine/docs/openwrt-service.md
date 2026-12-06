# OpenWrt 服务接管与进程外持久看门狗：隔离实现

2026-10-16。新增真实 OpenWrt `rc.common` / `procd` 服务覆盖层，以及独立的 `dwsplit-exec watchdog`。全部开发、内核写入和报文测试都在没有网卡、没有宿主共享目录的本地虚拟机中完成；没有连接、扫描或修改现网。

这仍是隔离原型，`mode=isolated_kernel`、`can_apply=false` 和原控制器 blocker 保留。覆盖层默认禁用，要求 `hpc.isolated_vm=1`，Go 还检查 VM 根网络空间只有 `lo`。不能指定现网设备或任意已有 namespace。

## 服务接管

规范文件位于 dwsplit 项目的 `integration/hpc/openwrt/root/`，原 1.4.4 七文件基线及原构建脚本保持不变。覆盖层只由隔离镜像制作工具复制到测试来宾，没有安装钩子、自动启用或生产固件包。

| 入口 | 行为 |
| --- | --- |
| `/etc/init.d/dwsplit start` | 启动独立恢复服务，再由 procd 管理 Go 协调进程；已有检查点复用同一隔离拓扑 |
| `stop` / `restart` | 通过同一协调入口停止选择与原 dwsplit 业务资源，保留独立严格 guard；不停止看门狗、不删除检查点 |
| `reload` / `reloadsets` | 调用原列表载入与路由刷新函数；不发布、确认或延长策略期限 |
| `refresh_routes` / 热插拔 `95-dwsplit` | 有限接口事件进入协调锁；目前只允许合成 `wan_fixture` |
| `emergency` / `restore` | 调用原应急函数，验证 HPC 资源和其他所有者资源未变 |
| `/etc/init.d/dwsplit-watchdog` | 独立 procd 服务，分别 respawn；主服务退出、强制终止和正常停止都不会停止它 |

旧路由/应急后台循环不再注册为第二套写入进程。一次性维护命令也使用同一检查点和协调锁，因此主进程已经退出时，服务停止仍能进入受限执行入口。自定义命令绕过 rc.common 的 procd 自锁，锁顺序仍为协调锁 → 原 dwsplit 路由锁。

procd 自动拉起进程不等于策略重新发布。主进程被杀后重新打开原状态，不增加确认期限；显式 stop/start 后，严格流量保持保护，必须再次显式 compile/publish/confirm。

`dwsplit_hpc` UCI 配置默认 `enabled=0`、`bootstrap=0`、`synthetic_fixture=0`。测试显式开启这些选项，且策略必须是 `illustrative_only=true`、`lifecycle=lab`。配置触发的 reload 只做维护，不隐式发布 YAML；enabled 改为 0 后 reload 会受保护地停止主服务，随后 stop 仍可清理选择资源，独立看门狗继续运行。

## 持久恢复

私有状态目录必须是 root 所有、权限 0700、无路径符号链接；锁和检查点为 root 所有的普通 0600 文件。检查点通过校验和、临时文件写入、文件 fsync、原子 rename 和目录 fsync 保存。校验和用于损坏检测，不是针对 root 篡改的签名。

`checkpoint.json` 是唯一恢复依据，`journal.json` 和 `expected-kernel.json` 是可读投影。保存内容包括：

- Linux boot ID、五个随机 namespace 名称及 inode；
- 完整校验过的计划、固定合成环境、计划历史和资源来源；
- 原墙钟与同次启动运行时长的双重确认期限、事务 ID/代次、上一确认资源和历史严格 guard；
- 精确 nft/路由/规则读回、dwsplit 资源指纹及其他所有者基线；
- 正在执行的 nft 原子替换意图和 legacy 维护标记。

每次操作都先取得跨进程协调锁，再重新读取检查点，校验计划和资源来源、源码/桥接指纹及 namespace 身份。没有跨进程缓存覆盖问题。确认超时取墙钟与本次启动运行时长两者先到者，系统时间后调不能续期；启动时长证据不可用时保守视为超时。守护进程退出只释放文件句柄；显式 `cleanup` 才销毁自己创建且 inode 匹配的隔离拓扑。

看门狗不调用主进程或网络 API。它定期重新打开检查点，推进确认超时，恢复中断的准备/回滚，保留严格 guard；缺失的 guard 可以按已登记意图复建，未知修改不会被覆盖。空闲检查不重写检查点或持续追加命令日志，避免把轮询变成高频持久写入。

单次 nft 替换前，先在临时私有 namespace 编译候选表，得到去除 kernel handle 的完整语义指纹，再持久化写前意图。中断后只接受精确旧状态或完整已知新状态；额外链/规则等未知状态拒绝接管。路由/规则仍只按实验资源、协议及完整选择器处理，没有全局 flush。

原 dwsplit 的多步维护不是原子事务。维护中断、未知资源变化或无法确认的所有权进入 `needs_local_recovery`，不会猜测并覆盖；已登记 guard 继续接受看护。临时候选 namespace 创建/清理中断也可能需要人工清理隔离实验，不把这类情况声称为全阶段自动恢复。

## 本地协议

在符合互锁的 Linux 来宾中，可直接运行：

```sh
/dwsplit-exec daemon --state-dir /persist/new-lab \
  --config /work/examples/executor.yaml \
  --environment /work/examples/executor-environment.yaml \
  --health /work/examples/health.yaml \
  --dwsplit-source /work/internal/policy/testdata/dwsplit-1.4.4 \
  --synthetic-fixture --bootstrap

# 另一个独立进程，可在主进程启动前运行。
/dwsplit-exec watchdog --state-dir /persist/new-lab

/dwsplit-exec ctl --state-dir /persist/new-lab --action status
/dwsplit-exec ctl --state-dir /persist/new-lab \
  --action publish --id example-v1 --expected-generation 0
/dwsplit-exec ctl --state-dir /persist/new-lab \
  --action confirm --id example-v1
```

命令是不同进程/终端的示例，daemon 和 watchdog 常驻。`--bootstrap` 只允许在没有状态的新目录创建拓扑；损坏、身份不符或旧启动状态不会被当作空状态覆盖。

服务使用 0600 Unix socket，并检查 root `SO_PEERCRED`。没有 TCP 监听或远端控制通道。`ctl` 返回结构化状态；`compile` 更新进程内候选，失败保留旧候选。发布必须显式给 ID 与代次，确认/回滚匹配当前事务 ID。进程重启后应重新 compile 并使用新的发布 ID；旧事务仍可按原 ID 查询和确认，不声称候选缓存跨进程保存。

`maintain --action ... --current-generation` 仅允许有限维护动作，在持锁后取当前代次；不能用它绕过发布的代次校验。`cleanup` 是显式隔离清理，先停止两个服务再调用。

## 隔离复现

使用固定的 [OpenWrt 24.10.7 官方 ARM64 根文件系统](https://downloads.openwrt.org/releases/24.10.7/targets/armsr/armv8/)：

| 文件 | SHA-256 |
| --- | --- |
| `openwrt-24.10.7-armsr-armv8-rootfs.tar.gz` | `3eaefd63c6111d11457dee5c726a8259e7b03d0165def94aebc6c95066adf655` |
| `openwrt-24.10.7-armsr-armv8-generic-ext4-rootfs.img.gz` | `7cb001e2d39311668eef07155d1eeb604a92216fdcc085e62cbad43125f708b4` |

内核与 nft/ip/conntrack 使用此前 SHA 固定的 Alpine 测试运行时，见 [kernel-lab.md](kernel-lab.md)。OpenWrt 自身 procd、ubus、UCI、rc.common 及库保持原样；测试工具的 Alpine ABI 放在私有目录。网络状态和原 dwsplit 桥接中的 UCI/接口读取仍是合成夹具。这个组合验证真实 OpenWrt 服务接口，不能代表目标 OpenWrt 原生内核/包版本兼容性。

```sh
make GO=/path/to/go kernel-test-binary
python3 tools/pack_openwrt_initramfs.py \
  --archive /path/to/verified-openwrt-rootfs.tar.gz \
  --alpine-root /path/to/prepared-alpine-root \
  --root /path/to/NEW-openwrt-test-root \
  --test-binary build/netnslab.test-linux-arm64 \
  --entry-binary build/dwsplit-exec-linux-arm64 \
  --output /private/tmp/hpc-kernel-vm/openwrt-test.gz
```

Swift VM 工具默认无网卡、无磁盘和无共享目录。可选第三个镜像参数只接受特定临时测试目录中的普通 `.ext4` 文件，挂载为来宾 `/persist`；不接受块设备或宿主共享目录。把已核对的官方 ext4 压缩镜像解压到新测试文件，再使用同一文件运行两次虚拟机。测试初始化不启动默认网络、SSH、DNS、NTP、下载器或交互 shell。

第一次运行全套内核/服务测试，然后在私有盘留下未确认事务；第二次冷启动只运行持久盘检查。必须同时检查来宾 `HPC_OPENWRT_TEST_EXIT=0` 和具体测试 PASS，不能仅检查 VM 进程退出码。

## 验证边界

已覆盖进程强制终止、独立 respawn、看门狗自身重启、超时回滚、最后确认资源恢复、nft 写前/写后中断、未知资源拒绝、guard 修复、空闲无持久写入，以及真实 rc.common 启停/刷新和热插拔入口。

跨虚拟机冷启动测试只证明检查点实际保存在 ext4，并拒绝使用旧 boot ID / inode 接管新环境。整机重启后的拓扑自动重建和生产恢复尚未开放；旧启动检查点要求显式重建隔离实验。它不是断电故障注入或存储硬件耐久性证明。

未验证目标设备固件、fw4 全量重载、NSS、真实 WAN/WireGuard、真实线路健康及完整双栈。看护存在有限检查间隔，所有保护被外部同时清除时不能承诺零泄漏；此前反例测试继续保留。现网能力和资源占用仍未读取。

最终结果见[机器可读报告](../examples/openwrt-service-verification.json)、[完整服务/内核日志](openwrt-service-tests-20261016.log)和[第二次冷启动日志](openwrt-reboot-tests-20261016.log)。完整套件 49 项测试/子测试通过、2 项按设计跳过；私有盘专用测试另外在两次启动中各通过一次。原 dwsplit 32 项回归、macOS 204 项 Go 测试/子测试及 race/vet 通过；Linux ARM64/AMD64 静态交叉构建通过，AMD64 没有内核运行验证。
