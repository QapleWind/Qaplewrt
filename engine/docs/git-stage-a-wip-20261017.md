# 阶段 A 开发中源码归档

本次归档由用户在“开发 Go 控制器离线原型”聊天中直接授权：

> 你先跟git管家联系上传下git吧

该授权仅增加私有 Git 源码归档范围。现网网络设备、DNS、代理、路由、防火墙及运行服务仍不连接、不修改、不部署。

## 基线与范围

- 仓库：私有 `qaple/homelab`。
- 稳定基线：`01fc5078411c11bf415a0e9b60ac38601a504425`，原分支 `agent/hpc-dwsplit-integration`。
- 本次计划分支：`agent/hpc-management-stage-a-wip`，由 Git 管家单独归档、提交及推送。
- 新增内容仅限 `homelab-policy-controller/`：管理规划模型、本机草稿存储与 HTTP 入口、管理命令入口、应用预设目录及相应策略扩展。
- 管理服务仅支持显式本机回环地址，发布与执行入口关闭。管理页面、预览与旧 SDWAN 导入仍未完成。
- 外部 SDWAN、DNS、运营商分流和架构项目不纳入本次新增快照；保留基线中已有的 dwsplit 集成。
- 排除编译产物、运行状态、草稿、工具链、虚拟机及镜像。保留稳定基线中的历史归档记录与复现材料。

此分支是 **WIP 源码快照**，不是阶段 A 完成版本，不能作为可部署构建。

## 本次实际验证

2026-10-17，在原开发目录使用已经恢复的本地 Go 1.26.9 darwin/arm64 工具链，运行：

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
GOCACHE=/private/tmp/hpc-phase-a-gocache \
/private/tmp/hpc-phase-a-toolchain/go/bin/go test -mod=vendor ./...
```

结果：整体检查失败。以下六个包通过：`cmd/dwsplit-exec`、`cmd/hpc`、`cmd/hpc-lab`、`internal/executor`、`internal/netnslab`、`internal/policy`。

`internal/management` 因未实现 `Preview` 和 `ImportSDWAN` 而构建失败；`cmd/hpc-manage` 因依赖它而构建失败。这两个缺口必须在后续阶段 A 开发中补齐。未把历史测试记录当作本次管理功能测试通过的证据，未运行隔离虚拟机或现网验证。

本地 Go 工具链归档摘要为 `f9bb7c0a02506c5d9bf0d1eb1f7ee6c7684f844ae49558308a0427b830e022cc`；工具链本身不上传 Git。

交付 Git 管家的固定快照另附逐文件 SHA-256 清单和构建输出，以便核验复制内容。推送分支与远端提交号由 Git 管家最终回报后确认，本文件不预先宣称上传成功。
