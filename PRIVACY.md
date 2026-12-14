# Privacy and data handling

[English](README.md) · [简体中文](README.zh-CN.md) · [Security reports](SECURITY.md)

This notice covers the Android integration built with the default settings in this repository. Review the source and signer of any build distributed by someone else.

## What runs on the phone

Android gives the app access to traffic routed through its VPN interface. FlClashZT checks managed destinations before applying Mihomo proxy policy. Access Control uses app identity to choose a route. Apps sharing a UID share a decision. For an unknown owner, Mihomo rules apply. DNS is shared. Bypassing the proxy does not guarantee that DNS goes directly to your network.

FlClash can store profiles, subscription URLs, credentials, rules and app selections. The ZeroTier core stores its device identity, memberships, controller state and recent LAN endpoints in app storage. The private identity lets this installation act as an authorized device. Never send it to a maintainer.

While the VPN runs, the integration remembers up to 256 observed peer addresses per network in memory. Opening the network page requests a local status snapshot, including addresses and peer IDs. When requests stop, the core normally removes the snapshot within about six seconds. An abrupt process exit can leave a stale file until the next start. The UI ignores snapshots older than four seconds.

## Who can see network data

- ZeroTier infrastructure, controllers and peers participate in discovery and routing. They may learn node IDs, network membership and network endpoints. LAN discovery can expose local endpoint information to peers. See [ZeroTier privacy information](https://www.zerotier.com/privacy-policy/).
- Proxy operators, DNS resolvers, subscription providers, remote rule sources and destination services may receive requests and related metadata according to your settings. Review providers before importing profiles or joining networks. A controller can change managed routes.
- The QR scanner includes Google ML Kit barcode scanning. [Google's terms](https://developers.google.com/ml-kit/terms) describe SDK usage and performance metrics sent to Google and possible contact for updates.
- The integration does not send the local status snapshot or diagnostic export to a project server. This statement covers the integration's own features. Upstream services and third-party builds have their own behavior.

## Backups, sharing and removal

The generated Android rules exclude the ZeroTier state directory, network ID file and optional external LAN debug directory from legacy Auto Backup, cloud backup and Android device transfer. These exclusions do not remove old backups. Other app data, including Clash profiles, remains subject to system backup policy. Device vendors and external backup tools can behave differently.

- The network export contains network IDs. It does not transfer the private identity. New installations require authorization.
- FlClash configuration archives may contain secrets. Protect local files and any remote backup destination you choose.
- The redacted diagnostic export includes version, states, counts, peer roles, path types, latency and relative event times. Review it before sharing. Preview builds with optional LAN diagnostics can write sensitive identifiers and endpoints. Never publish raw logs.

Remove a network in the app and restart the VPN to stop using it. Revoke obsolete nodes at the controller. Clearing app storage or uninstalling can destroy the local identity and configuration. Delete exported files and remote copies separately. For a suspected exposure, see [SECURITY.md](SECURITY.md).

## 中文摘要

扫码功能使用 Google ML Kit。根据 [Google 的说明](https://developers.google.com/ml-kit/terms)，该组件会向 Google 发送使用情况和性能指标，也可能联系服务器获取更新。

Android VPN 会处理进入隧道的流量。代理、DNS、订阅、规则服务和 ZeroTier 控制器可能根据配置接收到相关请求或网络信息。排除代理的应用仍共用 VPN 的 DNS。只加入可信网络并导入可信配置。

设备私钥、网络配置和局域网端点保存在应用目录。当前构建为 ZeroTier 状态目录、网络 ID 文件和可选的局域网调试目录设置了系统备份与换机排除规则。其他数据仍可能受系统备份策略影响，旧备份不会自动删除。历史虚拟 IP 只在本次 VPN 会话中用于显示。导出的网络列表、配置备份和原始日志可能包含敏感信息。清除应用数据前请先备份配置，换机后请在控制器撤销旧节点权限。
