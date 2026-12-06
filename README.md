# QapleWrt（QNAP QHora-301W NSS 定制固件）

专用于 **QNAP QHora-301W**（IPQ8072A 四核 ARM64，1GB RAM，4GB eMMC，2×10G + 4×1G）的高性能 5G 多线出口 + 统一 SD-WAN 网关固件，通过 GitHub Actions 从源码全量云编译。

## 核心特性

- **底座锁版本**：基于 `qosmio/openwrt-ipq`（`24.10-nss` 分支锁定 commit `2a9a39243cf39a053b25286826be711505605029`）。
- **高通 NSS 硬件加速**：内置 `qca-nss-drv`、`qca-nss-ecm`、`qca-nss-drv-vlan-mgr`、`qca-nss-drv-pppoe`，抗住 5G 多线/VLAN/PPPoE 出口流量；首次启动自动禁用冲突的软件/通用硬件流卸载。
- **纯有线极致精简**：编译期彻底剔除 `ath11k` / `wpad` / `mac80211` 无线组件，释放约 150–250 MB 内存。
- **统一 SD-WAN 引擎（`sdwan-engine`）**：Go 源码随流水线交叉编译进 `/usr/sbin/sdwan-engine`，配套 `sdwan-unified`、`sdwan-unified-boot` 与热插拔脚本，支持多线运营商分流、多级容灾、Geo/国家/ASN 分流、TProxy、`sing-box` 托管及阿里云线路级智能 DDNS。
- **内置常用组件**：
  - `sing-box`、`WireGuard`、`dnsmasq-full` + `https-dns-proxy`
  - `banip` + `ddns-scripts` + 中文 LuCI（`luci-ssl-openssl`）
  - 4G/5G USB 应急网卡驱动（`rndis` / `cdc-ncm` / `cdc-ether` / `qmi-wwan` + `uqmi`）
  - `prometheus-node-exporter-lua`（仅监听 LAN，供后端 x86 NAS 拉取）
  - `uboot-envtools` + `/etc/fw_env.config`（系统内切换双分区）

## 默认出厂配置

- 默认 LAN 管理 IP：`192.168.15.1/24`
- 主机名：`QapleWrt`，时区 `Asia/Shanghai`，内存环形日志（保护 eMMC）
- `sdwan-engine` 示例配置位于 `/etc/sdwan-unified/policy.yaml.example`，**首次启动不会自动启用占位策略**；按实际网口与密钥生成 `/etc/sdwan-unified/policy.yaml` 后执行：

```sh
/etc/init.d/sdwan-unified-boot enable
/etc/init.d/sdwan-unified enable
/etc/init.d/sdwan-unified start
```

## 双分区安全红线

- 永远保留另一侧分区为原厂 **QuRouter** 兜底。
- 首次刷机或换分区后如 `fw_printenv` 无法读取，先检查 `/proc/mtd` 确认 U-Boot env 分区名与 `/etc/fw_env.config` 是否一致。
- 切回原厂分区：

```sh
fw_setenv current_entry 1 && reboot
```
