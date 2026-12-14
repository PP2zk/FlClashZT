# Third-party notices for FlClashZT

Reviewed 2026-12-14 for local Android arm64 source preparation. The integration modifies FlClash's Android VPN, network settings and Go tunnel handling to use ZeroTier alongside Mihomo. The table identifies the source revisions used by the build. The notices here cover the principal source inputs and selected embedded components. An APK needs a separate review of what it actually ships.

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

Resolve these asset questions before distributing an APK or an assembled tree containing the assets.

- The bundled `assets/data/ASN.mmdb` identifies itself as GeoLite2-ASN. GeoLite data is created by [MaxMind](https://www.maxmind.com/). Verify provenance, redistribution rights, attribution and update requirements under the [applicable terms](https://www.maxmind.com/en/geolite/eula). Check the sources and permissions for `GEOIP.dat`, `GEOIP.metadb` and `GEOSITE.dat` separately. Configured update URLs do not identify the exact bundled files.
- JetBrains Mono 2.304 is copyright 2020 The JetBrains Mono Project Authors. Include the copyright and [SIL OFL 1.1](https://github.com/JetBrains/JetBrainsMono/blob/master/OFL.txt) with the font. Verify the exact `Twemoji.Mozilla.ttf` build and include applicable [Twemoji artwork attribution](https://github.com/mozilla/twemoji-colr/blob/master/LICENSE.md). Confirm rights for `Icons.ttf`, images, avatars and branding.

## Corresponding source for an APK

For a downloadable release, offer matching complete Corresponding Source alongside the APK at no extra charge and tell recipients where to obtain it. Include the exact upstream sources used, modifications with dated notices, integration files, build and installation scripts, dependency versions and required dependency sources. Supply the covered ZeroTier files in editable form with their notices. See GPL v3 sections 1, 5 and 6 and MPL sections 3.1–3.4.

Check the release's Flutter, Dart, Android, Go, Rust and native dependency inventories against its packaged assets and libraries. Supply applicable license and attribution materials with the release. Verify the source package can build the same configuration without private inputs. Commit references alone do not supply that package.
