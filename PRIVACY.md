# Privacy and data handling

[English](README.md) · [简体中文](README.zh-CN.md) · [Security reports](SECURITY.md)

This notice covers the Android integration built with the default settings in this repository. Review the source and signer of any build distributed by someone else.

## What runs on the phone

Android gives the app access to traffic routed through its VPN interface. FlClashZT checks managed destinations before applying Mihomo proxy policy. Access Control uses app identity to choose a route. Apps sharing a UID share a decision. For an unknown owner, Mihomo rules apply. DNS is shared. Bypassing the proxy does not guarantee that DNS goes directly to your network.

FlClash can store profiles, subscription URLs, credentials, rules and app selections. The ZeroTier core stores its device identity, memberships, controller state and recent LAN endpoints in app storage. A private recovery cache holds up to 256 next hops with network, local and peer MACs, device identity reference, public IPv4/IPv6 endpoints and times. Only verified direct paths seed it. Candidates expire after six hours and are pruned during use. They can receive bounded SDK handshakes on demand, never application data based on cache entries alone. The private identity lets this installation act as an authorized device. Never send it to a maintainer.

When DNS uses Fake-IP, this development version stores domain names, synthetic addresses, reuse deadlines and allocation positions in the app's private Mihomo cache by default. Domain names can reveal browsing activity. Entries can remain across restarts until displaced or explicitly flushed. Set `profile.store-fake-ip` to `false` in the effective profile for memory-only operation. This stops new persistent assignments without deleting previous data. The Android backup rules exclude `cache.db`. Never share that file. A previous version's cache may contain older records.

The app stores up to 96 ZeroTier path and recovery events in private storage across VPN restarts. Entries older than 24 hours are excluded from export and pruned on the next event. The export includes relative times, recent direct or relay observations, peer activity and local sequence numbers for recovery attempts. For neighbor probes it also records the attempt number, peer identity availability, upstream path availability, SDK route, queue or local UDP submission result and whether the first observed peer traffic was direct or relayed. Local submission does not confirm delivery. During recovery it samples UDP submission outcomes, packet classes, IP family, temporary upstream numbers, and short digests of random wire packet identifiers. These can match a packet in a paired capture. Public path checks report a local socket generation, address family, candidate source, lookup or send outcome and whether endpoints match. Recommendations from authenticated upstreams remain in memory for validation only and expire for use within 30 seconds. Interface names are used locally to detect link changes and are excluded from the export. The journal excludes addresses, node IDs, network IDs, raw packet IDs and packet contents.

The app keeps up to 64 recent routing and VPN health events in private storage across VPN stops. Scheduling gaps can include awake and sleep intervals, expired UDP flow and physical DNS query counts, and cumulative VPN-session counts of TUN handler arrivals and UDP DNS relay attempts, writes, delays and failures. Slow or failed UDP DNS relays can also trigger these counters without a scheduling gap. These samples contain no query names, payloads, package names or battery settings. These contain local timestamps, counts and fixed categories for link changes, lookup or socket failures and subsequent successes. They contain no app identities, hostnames, addresses or payloads. Export uses relative times and works while offline. A mapping error group includes the number of distinct UIDs and destination addresses, each capped at 64. The transient sets stay in memory and only counts are written. Delayed or retried UDP classifications may record the reason, maximum queue wait, retry count, prior flow presence, routing decision and distinct tuple count (up to 64 per group). UDP diagnostics can link dispatch decisions, expiry, cancellation, reopening and reply forwarding by a random local tuple ID and socket generation. They can include packet counts, queue depth and relative send and reply ages. Up to 64 recent tuple associations can be reused for one minute after retirement, in memory only. The ID does not identify an app or grant direct access. Normal handoff does not establish the final outbound rule. Multi-address TCP races report address family, elapsed time and outcome for failed, cancelled or competing attempts. Fast uncontested wins are omitted. Dial failure groups include the protocol, error category, address family when known, literal or resolved target, and the first attempt's duration and time since link selection. Slow, failed, retried or late physical DNS attempts may include the attempt number, wait or completion time, queue time, number of additional callers, outcome category and whether the result was discarded. To distinguish later success on the same UID and protocol, up to 64 pairs are matched in memory for one minute. Only the result is recorded. Pool counters cover the current core process. New events replace older entries.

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

本开发版在 Fake-IP 模式下默认将域名、虚拟地址、保护期限及分配进度保存在应用私有的 `cache.db` 中，跨重启保留。域名可能反映浏览活动，请勿分享该文件。生效配置中设置 `profile.store-fake-ip: false` 可使用纯内存模式，不会删除先前保存的记录。系统备份和换机规则已排除该文件。映射诊断只保留失败的类别、发生次数、去重后的应用 UID 数和目标地址数（各计至 64）及地址池统计，不导出域名、UID 或地址。延迟或重试的 UDP 归属查询可能记录原因、最长排队时间、重试次数、是否已有会话、分流决定及组内不同连接四元组的数量（最多 64）。UDP 诊断通过本地随机编号和套接字代次关联分流、到期、取消、重建及回包转发，可记录收发包数、排队包数及距上次收发的时间。会话结束后最多保留 64 条内存关联供一分钟内复用。编号不能识别应用或授予直连权限，交给常规处理也不能确定最终出口。多地址 TCP 拨号记录失败、取消或参与竞争的尝试的地址族、耗时和结果，省略无需竞争就快速成功的连接。直连拨号失败按协议、错误类别、地址族及地址来源分组，记录组内首次拨号耗时和距网络选定的时间。对于缓慢、失败、重试或迟到的物理 DNS 查询，诊断可记录尝试序号、等待或完成耗时、排队耗时、额外共享请求数、结果类别及是否为迟到结果。为识别同一 UID 和协议后续是否成功，最多在内存中匹配 64 组，匹配窗口为一分钟，只记录匹配结果。

应用私有目录中最多保留 96 条 ZeroTier 路径与恢复事件，重启 VPN 后仍可查看。超过 24 小时的记录不再导出，在下次写入时清除。记录包含事件时间、近期直连或中继状态、节点活动标记与恢复尝试序号，导出时使用相对时间。邻居探测还会记录尝试次数、节点身份与上游路径是否可用、SDK 选路、排队或本地 UDP 提交结果，以及首次观察到的节点流量经直连还是中继到达。提交成功不代表对端已收到。恢复期间还会抽样记录 UDP 提交结果、包类别、IP 版本、临时上游编号和随机包标识的短摘要，用于与同步抓包比对。日志不含地址、节点 ID、网络 ID、原始包 ID 或数据包内容。

应用在私有目录缓存最多 256 个下一跳的网络、设备身份引用、本地与对端 MAC、已验证直连的公网 IPv4/IPv6 端点及时间。候选端点有效期为 6 小时，运行时清理。仅按需向候选端点发送有限次数的握手探测，不凭历史记录转发业务数据。

设备私钥、网络配置和局域网端点保存在应用目录。当前构建为 ZeroTier 状态目录、网络 ID 文件和可选的局域网调试目录设置了系统备份与换机排除规则。其他数据仍可能受系统备份策略影响，旧备份不会自动删除。历史虚拟 IP 只在本次 VPN 会话中用于显示。导出的网络列表、配置备份和原始日志可能包含敏感信息。清除应用数据前请先备份配置，换机后请在控制器撤销旧节点权限。
