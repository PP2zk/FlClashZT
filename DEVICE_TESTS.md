# Android device and network checks

Use the read-only [ADB sampler](tools/android/tests/device_matrix.py) on authorized devices. It opens new connections to the two targets you specify. It never installs an APK, starts a VPN, changes a radio or signs in to SSH. Run only against an SSH endpoint you control and an HTTPS endpoint intended to return 204. An existing authorized ZeroTier network, a reachable managed SSH IP and a working Clash profile are prerequisites. Use a public URL without secrets. ADB command lines and system logs on the host and phone may expose the targets.

## Before upgrading an earlier integration based on FlClash v0.8.94

Export a local backup first. The SQLite schema advances from 2 to 26. Compare the selected profile, profile files, access policy and app lists after the update. Check the authorized node ID and assigned addresses separately. An in-place package update keeps private storage, but a profile backup cannot restore the private ZeroTier identity. Avoid uninstalling or clearing data.

For a host widget test use a disposable generated tree. Set both `hooks.user_defines.setup.build_assets` and `hooks.user_defines.rust_api.build_assets` to false in its pubspec, run `flutter pub get --enforce-lockfile`, then `flutter test --no-pub test/zerotier_view_test.dart` after copying the test as in Android CI. Keep the native hooks enabled for APK builds.

## Run

Use Python 3.11+ and the Android SDK platform tools. Check device identifiers locally with `adb devices -l`. Keep USB connected for handoffs. Wireless ADB may drop during a switch.

From the repository root, replace the uppercase placeholders and use one `--serial` per device. Add `--preview` for the preview application, `--port` for a different SSH port and `--adb` for a platform-tools executable outside PATH.

```sh
python -B tools/android/tests/device_matrix.py --serial DEVICE_A --ssh-ip MANAGED_IP --https-url https://connectivitycheck.gstatic.com/generate_204
python -B tools/android/tests/device_matrix.py --serial DEVICE_A --serial DEVICE_B --ssh-ip MANAGED_IP --https-url https://connectivitycheck.gstatic.com/generate_204 --samples 60 --interval 1 > build/handoff.jsonl
```

Create the local `build/` directory first if needed and use a new filename for each run. On Windows PowerShell 5 use `| Out-File -Encoding utf8 build/handoff.jsonl` to save UTF-8. The defaults are one sample, the release package and TCP port 22. Up to four devices run at once. Longer runs incur mobile traffic when you enable mobile data. The interval is a minimum start-to-start time in seconds. Probes do not overlap between samples on one device.

## Compare

| Case | Action | What to record |
| --- | --- | --- |
| Installed arm64 phone, home Wi-Fi | Start the intended VPN and take three samples | Owner, SSH greeting, HTTPS 204 and the app's peer path |
| Second phone or Android release | Repeat with the same authorized targets | Keep a local mapping from report index to model and OS. Mark missing hardware as untested |
| Cellular, then Wi-Fi | Begin continuous sampling on Wi-Fi. Manually switch to cellular after stable samples and switch back after recovery | Last stable sample, first sample on the changed underlay, first pass and subsequent consecutive passes for each leg |
| Different Wi-Fi, same network ID | Rejoin on a second access network and repeat | Record relay or direct separately. Both can support successful SSH |
| Emulator or absent package | Check the emulator separately | A missing package, incompatible ABI or unavailable tooling cannot establish physical device behavior |

Restore the prior radio state after testing. Keep failed samples in the file. If the target's route overlaps the physical LAN, use a different managed destination for this check.

## Interpret

Each JSON line uses a one-based device index in first argument order. It includes relative start and end times in seconds, SDK version, arm64 primary ABI flag and emulator detection from Android QEMU properties when available. The output omits serials, model names, addresses, URLs, network and node IDs, banners and raw command output. Inspect records before sharing.

A pass requires Android to report the selected VPN package, a route through a TUN for the SSH IP, a fresh SSH 2.0 banner, and a validated IPv4 HTTPS 204 with a source address on that same TUN. No redirects are followed. The SSH target can be IPv4 or IPv6. These probes use the Android shell UID. They do not test application-specific access control, SSH credentials, proxy exit selection or direct versus relay. Check a managed peer's status separately in the app.

The sampler compares the VPN network handle and active default transport before and after each probe pair. A detected change yields `transition`. On vendor builds with different connectivity output, `unknown` underlay does not verify a switch. A `vpn_owner_unknown`, `multiple_vpns`, `probe_tools_missing`, `command_failed` or `adb_unavailable` record needs local inspection. `not_installed` and missing tools end sampling for that device. Exit code zero means each selected device's **last** sample passed. It says nothing about earlier outages. Sample timing gives bounds on observed recovery, not an exact handoff time or packet loss rate.

Run the offline parser and decision tests with `python -B -m unittest discover -s tools/android/tests -p test_device_matrix.py`. They use synthetic Android responses and do not access ADB.

## Network and backup checks

On each arm64 device, use a test network you control. Compare the node ID to the controller before and after a VPN restart. Check the pending or denied state before authorization and the assigned IPv4 and IPv6 prefixes after authorization. Compare the peer's receipt indicator with recent traffic in both directions. A cached preferred endpoint without a recent packet should become unknown.

Before generating traffic, expand an idle peer with no known address. Check that a second tap collapses it. Leave it expanded, connect to the authorized virtual IP and verify the address appears. After at least 65 seconds without new traffic, verify that the address is marked Last known. Collapse it again and wait for another refresh. Verify that the address stays hidden.

On disposable test devices, check an in-place upgrade separately from a cloud restore and a device transfer. An upgrade with the same package and key should keep the node ID. A clean restore or transfer from a build with the exclusion rules should require a new identity and manual network import. Confirm the source node has not been cloned. Record Android versions and the backup transport used. Do not dump keys or publish identifiers.

Back up the network list, import the same file and check that no duplicates appear. On another installation, cancel the preview once and verify nothing changed. Then confirm the import and verify the receiving node kept its own ID. Activate the new list by restarting the VPN. Check that restoring a diagnostic file fails without changing the list.

After a handoff, open the network page and export diagnostics. Check event ordering and route counts. Confirm the report omits real addresses, URLs and identifiers. Keep raw configuration backups private.

Run these offline checks from the repository root after a preview build. The widget test uses a synthetic status file, mocked platform calls and a 360 × 800 logical-pixel display. It does not test Android file pickers or an actual controller.

```sh
dart tools/android/tests/zerotier_backup_test.dart
dart tools/android/tests/zerotier_status_test.dart
cp tools/android/tests/zerotier_view_test.dart build/preview/flclash/test/
cd build/preview/flclash
# In this disposable tree, set both build_assets flags to false as described above.
flutter pub get --enforce-lockfile
flutter test --no-pub test/zerotier_view_test.dart
```
