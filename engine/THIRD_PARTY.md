# 依赖与构建记录

固定模块版本见 `go.mod` / `go.sum` / `vendor/modules.txt`，运行时无外部服务依赖。

| 模块 | 固定版本 | 作用 | 许可证位置 |
| --- | --- | --- | --- |
| go.yaml.in/yaml/v3 | v3.0.5 | YAML AST 与严格结构解码 | vendor/go.yaml.in/yaml/v3/LICENSE |
| golang.org/x/net | v0.57.0 | IDNA 域名规范化、隔离测试 DNS 报文 | vendor/golang.org/x/net/LICENSE |
| golang.org/x/text | v0.40.0 | IDNA 传递依赖 | vendor/golang.org/x/text/LICENSE |

Go 工具链未打包进项目。本次使用本机已有 Go 1.26.9 darwin/arm64；开发阶段仅从 Go 模块仓库取得固定依赖并校验，之后使用 vendor 且 GOPROXY=off、GOSUMDB=off 构建测试。未连接 homelab 设备。

`internal/policy/testdata/dwsplit-1.4.4/` 是用户本地 dwsplit 项目的 7 个原样源码/打包文件，仅作为源码契约测试夹具；不是新增 Go 模块，也不由控制器安装或执行。来源和摘要见 `dwsplit-profile.json` 与 `docs/dwsplit-compatibility.md`。


隔离组件执行实验另外运行两个独立进程，不链接进 HPC 二进制；版本与摘要见 `tools/component-runtime-lock.json`。sing-box 复用 SDWAN 已构建的 v1.14.2 Linux ARM64 核心及其 `licenses/` 完整许可清单；上游许可证副本保存在 `docs/licenses/sing-box-LICENSE`。AdGuardHome 为官方 v0.107.79 Linux ARM64 发行包，许可证原文见 `docs/licenses/AdGuardHome-GPL-3.0.txt`。打包测试来宾时保留两者的许可文件；程序和官方下载压缩包均不纳入源码归档。
