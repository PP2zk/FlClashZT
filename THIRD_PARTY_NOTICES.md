# Third-party notices for FlClashZT

Reviewed 2026-12-15 for the pinned Android arm64 integration. The integration modifies FlClash's Android VPN, network settings and Go tunnel handling to use ZeroTier alongside Mihomo. The table identifies the source revisions used by the build. The notices here cover the principal source inputs and selected embedded components. An APK needs a separate review of what it actually ships.

| Source | Revision | Terms |
| --- | --- | --- |
| [FlClash v0.9.5](https://github.com/concord-net/FlClash/tree/deba70d80d2af509171f9c6465de9d14719f0399) | `deba70d80d2af509171f9c6465de9d14719f0399` | [GPL v3](LICENSE) |
| [Mihomo / Clash.Meta](https://github.com/chen08209/Clash.Meta/tree/fea29264f541cba170bb8b7dda84697aa1dbcc3b) at `core/Clash.Meta` | `fea29264f541cba170bb8b7dda84697aa1dbcc3b` | [GPL v3](LICENSE) |
| [Prism UI](https://github.com/chen08209/prism_ui/tree/cae9a43572bddb9b20b9350ef7fde3f434a758c7) at `plugins/prism_ui` | `cae9a43572bddb9b20b9350ef7fde3f434a758c7` | [GPL v3](LICENSE) |
| [ZeroTier One 1.16.2](https://github.com/zerotier/ZeroTierOne/tree/fc5c3ec22090b5b2a0f274e863651fe9ca489bf4) | `fc5c3ec22090b5b2a0f274e863651fe9ca489bf4` | [Upstream license map](licenses/ZeroTierOne.txt) and [MPL 2.0](licenses/MPL-2.0.txt) |

## ZeroTier source boundary

The native target uses `node/*.cpp`, `osdep/OSUtils.cpp`, headers including `include/ZeroTierOne.h`, and selected external dependencies. ZeroTier, Inc. retains its copyright. The target excludes `nonfree/`. Keep that directory out of redistributed source bundles. Preserve individual file notices, including public-domain dedications.

The frame delivery change in `node/Switch.cpp` and any LAN diagnostics changes to `node/Peer.cpp` remain under MPL 2.0. In the combined GPL v3 work, eligible MPL-covered code is additionally offered under GPL v3 under [MPL section 3.3](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). Preserve both options for recipients. No Exhibit B exclusion was found in the selected ZeroTier core sources.

- [LZ4, BSD 2-Clause](licenses/LZ4.txt) is embedded in `node/Packet.cpp`. Reproduce its notice with binaries.
- [prometheus-cpp-lite](licenses/prometheus-cpp-lite.txt) and its bundled [http-client-lite](licenses/http-client-lite.txt) use MIT terms. The latter is on the include path.
- nlohmann/json 3.10.2 includes an [MIT header](licenses/nlohmann-json-header.txt) and a [directory notice](licenses/nlohmann-json.txt). Preserve the header's embedded credits, including Florian Loitsch and Bjoern Hoehrmann, the CC0 dedication and the [Apache 2.0](licenses/Apache-2.0.txt) Google Abseil excerpt.

## FlClash dependencies and assets

FlClash includes [wifi_ssid](licenses/wifi_ssid.txt) and [Cargokit](licenses/Cargokit.txt). The local plugin license files for `proxy`, `rust_api` and `window_ext` contain placeholders. Check applicable project and component terms for each shipped plugin.

### Packaged notices and fonts

The generator copies the GPL and selected component notices into `assets/flclashzt-licenses/` and records their SHA-256 values in `sources.json`. Packaging and signing check their bytes and the two font hashes against the [reviewed inputs](tools/android/build_combined.py). See [asset credits](licenses/FlClashZT-assets.txt). These checks cover identity and attribution only.

- `JetBrainsMono-Regular.ttf` matches the [v2.304 binary](https://github.com/JetBrains/JetBrainsMono/blob/v2.304/fonts/ttf/JetBrainsMono-Regular.ttf). Copyright 2020 The JetBrains Mono Project Authors. The package includes the [SIL OFL 1.1](licenses/JetBrainsMono-OFL.txt).
- `Twemoji.Mozilla.ttf` matches [TwemojiCOLRv0.ttf from Emoji-COLRv0 vNov22](https://github.com/Emoji-COLRv0/Emoji-COLRv0/releases/tag/vNov22) byte for byte. The [tagged credits](https://github.com/Emoji-COLRv0/Emoji-COLRv0/blob/vNov22/README.md#twemoji) describe the Twemoji artwork under CC BY 4.0. The [current table](https://github.com/Emoji-COLRv0/Emoji-COLRv0#information-on-the-emoji-sets) lists CC BY-SA 4.0 for the font. Retain both references and confirm the grant for the converted font before distribution.

### Data and other outstanding items

The following SHA-256 values identify the uncompressed entries under `assets/flutter_assets/assets/data/` in the reviewed arm64 build. They match [FlClash's pinned files](https://github.com/concord-net/FlClash/tree/deba70d80d2af509171f9c6465de9d14719f0399/assets/data). The [last upstream change](https://github.com/concord-net/FlClash/commit/ed7868282a94ba8bd66e31f719349ba12fb16e50) and configured update URLs do not establish redistribution rights.

| File | SHA-256 | Evidence |
| --- | --- | --- |
| ASN.mmdb | `c0507cfb091f42ac525f4eb8a0051a7897f5fac72e852799e01096583566033b` | GeoLite2-ASN, built 2025-09-03 UTC |
| GEOIP.metadb | `7722ab3c5518a27de61f4d444528dbdf3d6067d1614b6c84c66b732fbf9021d7` | Meta-geoip0, built 2025-09-05 UTC |
| GEOIP.dat | `2dea9374371ee651b15705293ebd25076cc62948eb8fb8121d69e25db5e1add8` | Country/IP rules, source dataset unverified |
| GEOSITE.dat | `098b98841c252e4b0c83cfea9fae19a97b018e142070406f019f7343b9784ad5` | Domain rules, source dataset unverified |

The [MaxMind GeoLite EULA](https://www.maxmind.com/en/geolite/eula) addresses attribution, downstream terms and disposal of superseded versions within 30 days of updates. See also [MaxMind's redistribution guidance](https://support.maxmind.com/knowledge-base/articles/commercial-license-for-geolite). A permanent APK with a fixed database needs a confirmed distribution and update path. Resolve each dataset separately. Simply deleting files breaks [first-run initialization](https://github.com/concord-net/FlClash/blob/deba70d80d2af509171f9c6465de9d14719f0399/lib/core/controller.dart#L49-L83), which extracts every missing file before starting the core.

- The service icons include [upstream credits](https://github.com/concord-net/FlClash/blob/deba70d80d2af509171f9c6465de9d14719f0399/assets/images/services/LICENSE.md). Check the launcher and About artwork, including `icon.png`, `icon.ico` and the two contributor portraits, separately. The reviewed APK contained no `Icons.ttf`.
- The scanner includes `libbarhopper_v3.so` from [ML Kit barcode-scanning 17.3.0](https://developers.google.com/ml-kit/vision/barcode-scanning/android) and three model assets. Review [ML Kit terms](https://developers.google.com/ml-kit/terms), source availability, compatibility with the combined license and disclosures before distributing this build.

## Corresponding source for an APK

For a downloadable release, offer matching complete Corresponding Source alongside the APK at no extra charge and tell recipients where to obtain it. Include the exact upstream sources used, modifications with dated notices, integration files, build and installation scripts, dependency versions and required dependency sources. Supply the covered ZeroTier files in editable form with their notices. See GPL v3 sections 1, 5 and 6 and MPL sections 3.1–3.4.

Check the release's Flutter, Dart, Android, Go, Rust and native dependency inventories against its packaged assets and libraries. Supply applicable license and attribution materials with the release. Verify the source package can build the same configuration without private inputs. Commit references alone do not supply that package.
