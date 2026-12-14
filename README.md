# FlClashZT

[简体中文](README.zh-CN.md) · [Build guide](BUILDING.md) · [Privacy](PRIVACY.md) · [Security](SECURITY.md)

Use FlClash proxy rules and reach devices on ZeroTier from **one Android VPN**. No root or Shizuku required. For example, you can SSH to a workstation on a private network while another app accesses the internet directly.

**[Download the stable APK · v2026121502](https://github.com/PP2zk/FlClashZT/releases/download/v2026121502/FlClashZT-2026121502-arm64.apk)** · [Latest release and checksums](https://github.com/PP2zk/FlClashZT/releases/latest)

Requires Android 7.0 or later on arm64. The release package is `org.flclashzt.app`.

## Install and connect

1. Download and install the APK above. To keep your settings and ZeroTier identity when updating FlClashZT, install over the existing release.
2. If you are switching from upstream FlClash or the preview, back up your settings and restore them in FlClashZT. Each app has separate storage.
3. Import a trusted Clash profile, enable VPN mode and open **Profiles → ZeroTier Networks → Add Network**. Enter the 16-digit hexadecimal network ID. Repeat for additional networks.
4. Start the VPN and approve Android's request. Restart the VPN after changing the network list. On the same page, copy the node ID and authorize it on each private network's controller. Set addresses and managed routes there.
5. Expand a joined network to see its addresses and routes. Test a managed destination and a public site separately.

Android allows one active VPN per user. Stop other VPN clients first. If an old FlClash core still owns the DNS or proxy port, stop it before reopening this app. A new installation gets a new ZeroTier identity.

## Build a preview from source

Install the [pinned toolchain](BUILDING.md) and run these commands from the repository root with a fresh output directory.

```sh
python -B -m unittest discover -s tools/android/tests
python -B tools/android/build_combined.py --output build/preview
```

The resulting `build/preview/FlClashZT-arm64.apk` uses the package ID `org.flclashzt.app.preview` and can be installed alongside the stable release. [Review redistribution requirements](THIRD_PARTY_NOTICES.md) before sharing a build.

## Which traffic goes where?

| Destination or policy | Behavior |
| --- | --- |
| Managed IPv4 or IPv6 destination | ZeroTier takes priority. The longest matching prefix wins. Ties between networks are blocked. |
| Other destinations | Mihomo applies the selected profile and Rule, Global or Direct mode. Default internet routes stay with FlClash. |
| Access Control → Reject Selected | Listed apps bypass the proxy and retain ZeroTier access. |
| Access Control → Accept Selected | Unlisted apps bypass the proxy and retain ZeroTier access. |

The integration accepts [selected private and special-use prefixes](tools/android/overlay/networks.go). A known route can be blocked while authorization is pending. Before initial configuration an unknown prefix can follow the ordinary internet policy. Apps sharing a UID share a decision. Unknown owners follow Mihomo. DNS is shared, and existing connections can retain their old route.

## Read the network page

- **Online** reports the node's connection to ZeroTier. Check each network's authorization separately. Tap a network to show or hide addresses and routes. Use the pencil to edit an expanded network, or tap the row directly when there are no details.
- **Peers** lists up to 256 peers across networks, including infrastructure. Tap any row to expand or collapse it. **Direct** and **Relay** describe recent inbound traffic. **Unknown** means no evidence in the last 30 seconds. A working path does not guarantee that a particular service is reachable.
- Virtual addresses come from ARP and IPv6 neighbor discovery. **No virtual IP available** is normal before traffic or for infrastructure nodes. After one minute, an expired mapping appears as **Last known** for the rest of the VPN session, subject to a limit of 256 observations per network. Opening the list does not probe peers or query Central.

## Back up and troubleshoot

Use **Tools → Backup and Restore** for Clash settings and profiles. Under **ZeroTier Networks → ⋮**, export or restore network IDs separately. Restoring adds new IDs after confirmation. The export excludes device keys, assigned addresses and subscriptions. Keep it private.

For support, use **Export redacted diagnostics** and review the result before sharing. See [device checks](DEVICE_TESTS.md) and [security reporting](SECURITY.md). Report the build, Android version, VPN mode and connection type. Never post raw profiles or identity files.

## How it is maintained

The [generator](tools/android/build_combined.py) checks out pinned revisions of [FlClash v0.9.5](https://github.com/concord-net/FlClash), its Mihomo and Prism UI submodules, and [ZeroTier One 1.16.2](https://github.com/zerotier/ZeroTierOne). It applies the integration at build time. The [compatibility checker](BUILDING.md#check-upstream-releases) tests upstream changes without changing the pins. A passing patch check still requires a build and device tests.

The single-TUN approach was informed by [FlClashTier](https://github.com/ximalu/FlClash/tree/b89b35a18bcc657397807690cc39f6bf760ffec2). FlClashZT is an independent project and does not build from that fork. It is unaffiliated with those upstream projects.

[GPL v3](LICENSE) · [Third-party licenses and distribution notes](THIRD_PARTY_NOTICES.md)
