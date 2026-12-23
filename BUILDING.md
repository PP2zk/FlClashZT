# Building FlClashZT

[English](README.md) · [简体中文](README.zh-CN.md) · [Device checks](DEVICE_TESTS.md)

Run the commands from a clean checkout. The generator fetches four upstream Git revisions, verifies both FlClash gitlinks, applies the integration to a new tree and builds with the Android NDK and Flutter. See [the pinned inputs](THIRD_PARTY_NOTICES.md). A normal build needs network access to GitHub and the package repositories used by the toolchains. Never build untrusted code in an environment containing release secrets.

## Build an arm64 preview

Use Python 3.11+, Git, Flutter 3.50.1, Go 1.27.1, Rust 1.99.0 with the `aarch64-linux-android` target and JDK 21 on PATH. Set ANDROID_HOME to an SDK with platforms 34–37.0, platform-tools, Build-Tools 36.0.0 and 37.0.0, NDK 28.2.13676358 and CMake 3.22.1. Set ANDROID_NDK_HOME to the NDK directory. On Windows set LIBCLANG_PATH to a host directory containing libclang.dll for Rust bindgen and use a Visual Studio C++ developer shell. Accept Android SDK licenses locally. Dependency downloads require network access on a fresh machine.

```sh
python -B -m unittest discover -s tools/android/tests
python -B tools/android/build_combined.py --output build/preview
```

Choose a non-existent output directory. Reuse SDK and dependency caches between builds. The default package is `org.flclashzt.app.preview`. Find `FlClashZT-arm64.apk` and `sources.json` in that directory. The release-mode preview uses a local debug signer. Keep the same signer to update it. Automatic upstream app updates are disabled. Subscription refresh remains available.

- `--prepare-only` generates sources without compiling. Local Git inputs are supported via `--flclash-source`, `--mihomo-source`, `--prism-source` and `--zerotier-source`. Supply absolute paths containing the exact pinned commits.
- Verified builds remove selected staging files while keeping outputs, symbols, mappings, source trees and reusable caches. Use `--keep-intermediates` for inspection.
- Preview-only network seeds embed configuration in the app. Optional `--lan-diagnostics` records sensitive endpoint data. Both are off by default. Redact logs, network IDs, addresses, node identities and subscription details when reporting issues.
- [Android CI](.github/workflows/android.yml) runs generator, LAN cache and Go routing tests and builds a preview on pushes and pull requests unless only Markdown or `docs/` files change. Manual dispatch always runs the full job. It prints the checksum without publishing artifacts or using release secrets.

### Install on a test phone

With USB debugging authorized, choose the intended arm64 device from `adb devices`. Replace `SERIAL` with its serial number.

```sh
adb -s SERIAL install -r build/preview/FlClashZT-arm64.apk
```

The preview has a separate app ID and storage. Android requires a compatible signing certificate and version code to update an installed package. If the signer changes, keep the old installation until you have a backup and a plan to authorize a new node. Never share a debug keystore.

On Windows, open an x64 Visual Studio developer shell. Keep the build path short. Confirm that `flutter`, `go`, `rustc` and `java` resolve to the intended versions. The SQLite build hook downloads its Android library from GitHub Releases. If a download fails, check connectivity and the version and digest in the pinned sqlite3 package before retrying. Do not disable integrity checks.

## Check upstream releases

Run from the repository root with Python 3.11+, Git and curl. The [workflow](.github/workflows/upstream.yml) runs on Mondays at 02:17 UTC and supports manual dispatch once enabled on GitHub. A local checkout has no background scheduler.

```sh
python -B tools/android/check_upstream.py --json build/upstream-check.json
```

The [checker](tools/android/check_upstream.py) resolves GitHub's latest stable FlClash and ZeroTierOne releases to tagged commits. Mihomo and Prism UI follow each FlClash revision's `core/Clash.Meta` and `plugins/prism_ui` gitlinks. The checker tests the pinned baseline, each changed upstream independently and both together when both change. Each case applies the build's standard and LAN diagnostic patches in separate temporary trees. No upstream build runs and pins stay unchanged.

Use `--sources-dir PATH` to read pinned Git objects from `PATH/flclash`, `PATH/flclash/core/Clash.Meta`, `PATH/flclash/plugins/prism_ui` and `PATH/zerotier`. Add `--pinned-only` for an offline baseline check.

Exit 0 means all patches applied, even if updates are available. Exit 1 means patch drift or an additional submodule requiring review. Exit 2 means a check was incomplete, for example after a network error. Read the first failure per mode in the summary or JSON report. Actions keeps the report for 30 days. Review dependencies, build and test on a device before adopting a candidate.

## Sign locally

Use a fresh output path outside personal directories. Flutter can embed the absolute Dart plugin registrant URI in the compiled app. Choose a writable build root with a neutral name such as C:/FlClashZT-build on Windows. The signer rejects common home-directory URIs and nonempty network seeds.

For `org.flclashzt.app`, replace the sample code 3001 with a value greater than 2000 and greater than any previously shipped version code. Replace the example PKCS12 path and expected certificate fingerprint. Keep the key outside the repository. Use one password for the store and key, with alias `flclashzt` or specify `--alias`. Back up the keystore and password separately. Losing them prevents ordinary updates.

```sh
python tools/android/build_combined.py --release-candidate --version-code 3001 --output /work/flclashzt/rc
python -B tools/android/sign_release.py /work/flclashzt/rc --keystore /secure/path/release.p12 --certificate EXPECTED_SHA256
```

Sign only a trusted local build from a clean checkout. The manifest records source hashes and cannot authenticate an untrusted input. Leave the key and password out of the build environment. The signing command prompts for the password or reads FLCLASHZT_STORE_PASSWORD for that process. It checks package identity, the expected public certificate and payload integrity. For your release package, install only the final signed file from `build/releases/FlClashZT-<versionCode>/`. The intermediate candidate has a different signer. The final directory also includes release metadata, input hashes and SHA256SUMS.

## Redistribution

Inspect `assets/flclashzt-licenses/` inside the APK. The builder records notice hashes in `sources.json`. Both packaging and offline signing verify these files and the reviewed font binaries. To sign a candidate created before these checks, rebuild it with the updated generator first.

A successful build and signature check do not establish redistribution rights. Review the [source and asset checklist](THIRD_PARTY_NOTICES.md) before sharing binaries. The generated tree contains third-party materials beyond the files tracked in this repository. Keep raw build logs private. They can contain environment values and personal paths.

### GitHub release checks

A tag push checks the Android workflow for the exact commit on the default branch. It can wait up to 20 minutes for an active push run. Only a successful run with a successful `verify` job qualifies. A missing run, failed check, timeout or API error starts a full preview. A preview result never replaces release signing or artifact verification.

After publishing, verify the tag, latest release, anonymous downloads, checksums and stable links. Report the release immediately with links to pending Actions runs. Leave those checks running on GitHub in the background. Review failures separately without replacing published files.

### GitHub release notes

Build and sign from the same clean public revision. The signer records HEAD at signing time. Check that the revision in `RELEASE.md` matches the public tag and that the source links below provide the exact inputs in `sources.json`, including required dependency sources and build scripts. Test access without a maintainer account. Keep those sources available while offering the APK.

Attach the four files from the signed release directory unchanged. Run `sha256sum -c SHA256SUMS` there before upload. Fill in the following text in the GitHub release description. Editing the generated `RELEASE.md` would invalidate its checksum.

```markdown
## FlClashZT <versionCode> · Android arm64

<Changes and known issues>

Install FlClashZT-<versionCode>-arm64.apk (org.flclashzt.app).
Verify the download against SHA256SUMS. The signing certificate SHA-256 is <digest from RELEASE.md>.

- [Integration and build instructions](https://github.com/PP2zk/FlClashZT/blob/<public-commit>/BUILDING.md)
- [Complete corresponding source](<public source archive or source index URL>) · Exact inputs in sources.json
- [Licenses and credits](https://github.com/PP2zk/FlClashZT/blob/<public-commit>/THIRD_PARTY_NOTICES.md)
```
