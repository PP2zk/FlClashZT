# FlClashZT

[English](README.md) · [构建指南](BUILDING.md) · [隐私说明](PRIVACY.md) · [安全反馈](SECURITY.md)

在 Android 上用一个 VPN 同时运行 FlClash 代理和 ZeroTier 私网。无需 root 或 Shizuku。例如，你可以用 SSH 访问私网工作站，同时让指定应用直连公网。

**[下载正式版 APK · v2026122302](https://github.com/PP2zk/FlClashZT/releases/download/v2026122302/FlClashZT-2026122302-arm64.apk)** · [最新版本与校验信息](https://github.com/PP2zk/FlClashZT/releases/latest)

适用于 Android 7.0 及以上的 arm64 设备。正式版包名为 `org.flclashzt.app`。

## 安装与连接

1. 下载并安装上方 APK。更新正式版时直接覆盖安装，保留现有配置和 ZeroTier 身份。
2. 如果从原版 FlClash 或预览版迁移，请先备份配置，再在正式版中恢复。各应用的数据彼此独立。
3. 导入可信的 Clash 配置，启用 VPN 模式。打开 **Profiles → ZeroTier Networks → Add Network**，输入 16 位十六进制网络 ID。可以添加多个网络。
4. 启动 VPN 并确认 Android 授权。修改网络列表后重启 VPN。在同一页面查看节点 ID，前往各私网的控制器授权节点，由控制器分配地址和管理路由。
5. 点击已加入的网络查看地址与路由。分别测试私网服务和公网网站。

同一 Android 用户只能同时运行一个 VPN。切换应用前请停止原 VPN。如果旧版 FlClash 后台仍占用 DNS 或代理端口，请先停止旧核心，再重新打开本应用。全新安装会生成新的 ZeroTier 身份。

## 自行构建预览版

按[构建指南](BUILDING.md)安装指定版本的工具链，在仓库根目录运行以下命令。每次构建使用新的输出目录。

```sh
python -B -m unittest discover -s tools/android/tests
python -B tools/android/build_combined.py --output build/preview
```

生成的 `build/preview/FlClashZT-arm64.apk` 使用独立包名 `org.flclashzt.app.preview`，可与正式版共存。分发前请阅读[第三方授权说明](THIRD_PARTY_NOTICES.md)。

## 流量如何分配

| 目标或设置 | 实际行为 |
| --- | --- |
| 匹配受管 IPv4 或 IPv6 路由 | 优先经过 ZeroTier。最长前缀优先，不同网络的同等匹配会被阻止。 |
| 其他目标 | 交给 Mihomo，按配置和规则、全局或直连模式处理。默认公网路由仍由 FlClash 管理。 |
| Access Control → Reject Selected | 名单内的应用绕过代理，仍能使用 ZeroTier。 |
| Access Control → Accept Selected | 名单外的应用绕过代理，仍能使用 ZeroTier。 |

受管路由支持[指定的私网及特殊用途地址范围](tools/android/overlay/networks.go)。等待授权时会阻止已知但未就绪的路由。首次取得配置前，未知网段可能按普通公网策略处理。共享 UID 的应用共用分流决定，无法识别归属的连接交给 Mihomo。DNS 仍然共用，已有连接可能继续使用原路径。

## 查看网络和节点

- **在线**表示节点已连接到 ZeroTier，每个网络的授权状态需单独查看。点击网络展开或收起地址和路由。展开后点铅笔编辑网络；没有详情时直接点网络行编辑。
- **节点**最多显示 256 个跨网络的 Peer，包括基础设施节点。点任意一行展开，再点收起。直连和中继反映最近 30 秒收到数据的路径，未知表示缺少近期证据。路径正常时，具体服务仍可能无法访问。
- 虚拟 IP 通过 ARP 和 IPv6 邻居发现获得。还没通信或节点属于基础设施时，可能显示“暂无虚拟 IP”。地址缓存一分钟后过期，此后会标为“历史地址”。历史记录仅保留在本次 VPN 会话，每个网络最多 256 条。打开列表不会主动探测节点或查询 Central。

## 备份与排查

在 **Tools → Backup and Restore** 备份 Clash 设置和配置文件。网络 ID 需在 **ZeroTier Networks → ⋮** 单独备份。恢复前会预览，确认后只添加新网络。导出文件不含设备私钥、分配地址和订阅，仍应妥善保管。

需要反馈时，可使用“导出脱敏诊断日志”，分享前请自行检查。附上版本、Android 版本、VPN 模式和连接类型。不要公开原始配置或身份文件。另见[真机测试](DEVICE_TESTS.md)和[安全反馈](SECURITY.md)。

## 项目关系与维护

[构建脚本](tools/android/build_combined.py)拉取固定版本的 [FlClash v0.9.5](https://github.com/concord-net/FlClash)、其 Mihomo 和 Prism UI 子模块，以及 [ZeroTier One 1.16.2](https://github.com/zerotier/ZeroTierOne)，构建时应用集成改动。[兼容性检查](BUILDING.md#check-upstream-releases)可检测上游更新及补丁适用性，不自动升级。检查通过后仍需构建和真机验证。

单 TUN 方案参考了 [FlClashTier](https://github.com/ximalu/FlClash/tree/b89b35a18bcc657397807690cc39f6bf760ffec2)。本项目独立维护，不依赖该 fork 构建，与上述上游项目无隶属关系。

[GPL v3](LICENSE) · [第三方许可与分发说明](THIRD_PARTY_NOTICES.md)
