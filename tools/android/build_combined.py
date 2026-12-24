#!/usr/bin/env python3
"""Assemble and build the pinned FlClash and ZeroTier Android sources."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
NOTICES = [ROOT / "LICENSE"] + [ROOT / "licenses" / name for name in (
    "Apache-2.0.txt", "Cargokit.txt", "FlClashZT-assets.txt", "http-client-lite.txt",
    "JetBrainsMono-OFL.txt", "LZ4.txt", "MPL-2.0.txt", "nlohmann-json-header.txt",
    "nlohmann-json.txt", "prometheus-cpp-lite.txt", "wifi_ssid.txt", "ZeroTierOne.txt",
)]
FONT_HASHES = {
    "JetBrainsMono-Regular.ttf": "a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f",
    "Twemoji.Mozilla.ttf": "61db6397b8b32b72c585d538ef698a84cf78cf2558a14046b3fa0ec4cc362540",
}
FLCLASH = "deba70d80d2af509171f9c6465de9d14719f0399"  # v0.9.5
ZEROTIER = "fc5c3ec22090b5b2a0f274e863651fe9ca489bf4"  # refs/tags/1.16.2
MIHOMO = "fea29264f541cba170bb8b7dda84697aa1dbcc3b"
PRISM = "cae9a43572bddb9b20b9350ef7fde3f434a758c7"
UPSTREAMS = {
    "prism": "https://github.com/chen08209/prism_ui.git",
    "flclash": "https://github.com/concord-net/FlClash.git",
    "mihomo": "https://github.com/chen08209/Clash.Meta.git",
    "zerotier": "https://github.com/zerotier/ZeroTierOne.git",
}
NDK_VERSION = "28.2.13676358"
APP_ID = "org.flclashzt.app"
APP_NAME = "FlClashZT"
APP_ENV = "stable"
PROFILE_FILES = ("zerotier_networks.dart", "zerotier_status.dart", "zerotier_backup.dart", "zerotier_backup_codec.dart")
FLUTTER_ARM64_VERSION_OFFSET = 2000
CORE_JNI = "android/core/src/main"
CORE_KOTLIN = f"{CORE_JNI}/java/com/follow/clash/core"
VPN_KOTLIN = "android/service/src/main/java/com/follow/clash/service/VpnService.kt"
NETWORK_KOTLIN = "android/service/src/main/java/com/follow/clash/service/NetworkObserver.kt"
REMOTE_KOTLIN = "android/service/src/main/java/com/follow/clash/service/RemoteService.kt"
APP_STATE = "android/app/src/main/kotlin/com/follow/clash/ServiceState.kt"


def run(command, cwd=None, env=None, capture=False):
    result = subprocess.run(
        [str(arg) for arg in command], cwd=cwd, env=env,
        stdout=subprocess.PIPE if capture else None, text=True, check=True,
    )
    return result.stdout if capture else None


def checkout(path, source, revision):
    run(["git", "init", "--quiet", path])
    run(["git", "fetch", "--quiet", "--depth=1", "--no-tags", "--", source, revision], cwd=path)
    run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=path)
    if run(["git", "rev-parse", "HEAD"], cwd=path, capture=True).strip() != revision:
        raise ValueError(f"Unexpected source commit in {path}")


def android_only(app):
    run(["git", "sparse-checkout", "set", "--no-cone", "/*", "!/linux/", "!/windows/"], cwd=app)


def edit(root, relative, *changes):
    path = root / relative
    text = path.read_text(encoding="utf-8")
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError(f"Pinned source anchor drift in {relative}: {old!r}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8", newline="\n")


def route_tun(root):
    # Preserve gomobile's callback/exception contract and send the snapshot
    # through the same JSON channel as the upstream Android TUN options.
    edit(root, "core/lib.go", (
        "type TunCallbacks interface {", "type TunCallbacks interface {\n\tRoutesChanged()",
    ), (
        't "core/tun"\n', 't "core/tun"\n\t"core/ztbridge"\n',
    ), (
        "listener  *sing_tun.Listener", "listener  *sing_tun.Listener\n\toverlay *ztbridge.Split\n\tapps *sing_tun.AppRouter\n\tgeneration int64\n\tpackages sing_tun.PackageCache",
    ), (
        "\ttunListener := t.Start(fd, stack, address, dns, options)",
        """	var settings struct {
		Generation int64
		PublicIPv6 bool
	}
	if err := json.Unmarshal([]byte(options), &settings); err != nil {
		_ = syscall.Close(fd)
		th.close()
		return false
	}
	th.generation = settings.Generation
	protect := th.callbacks.Protect
	th.apps = sing_tun.NewAppRouter(false, settings.PublicIPv6, th.resolveProxyBypass, t.PhysicalDialer(protect))
	tunListener, overlay := t.StartCombined(fd, stack, address, dns, options, protect, th.apps)
	th.overlay = overlay
	if overlay != nil { overlay.WatchRoutes(th.callbacks.RoutesChanged) }""",
    ), (
        "\tth.callbacks = nil",
        """	if th.apps != nil {
		th.apps.Close()
		th.apps = nil
	}
	if th.overlay != nil {
		th.overlay.Close()
		th.overlay = nil
	}
	th.callbacks = nil""",
    ), (
        "func (th *TunHandler) handleResolveProcess(source, target net.Addr) (int, string) {",
        """type connectionOwner = sing_tun.PackageDecision

func (th *TunHandler) resolveProxyBypass(source, target net.Addr) sing_tun.Ownership {
    uid, owner := th.resolveOwner(source, target)
    return sing_tun.Ownership{UID: uid, HasPackage: owner.PackageName != "", Direct: owner.BypassProxy}
}

func (th *TunHandler) handleResolveProcess(source, target net.Addr) (int, string) {
	uid, owner := th.resolveOwner(source, target)
	return uid, owner.PackageName
}

func (th *TunHandler) resolveOwner(source, target net.Addr) (int, connectionOwner) {""",
    ), (
        'if th.listener == nil || th.callbacks == nil {\n\t\treturn -1, ""',
        "if th.callbacks == nil || source == nil || target == nil {\n\t\treturn -3, connectionOwner{}",
    ), (
        'if uid < 0 {\n\t\treturn -1, ""\n\t}\n\treturn uid, th.callbacks.ResolvePackage(uid)',
        """if uid < 0 {
		return uid, connectionOwner{}
	}
	return uid, th.packages.Resolve(uid, th.callbacks.ResolvePackage)""",
    ), (
        "func StopTun() {",
        """func UpdateZeroTierNetwork(generation, network int64, addresses, device string, losing, internetV6 bool) {
	defer recoverExport("updateZeroTierNetwork")
	tunLock.Lock()
	defer tunLock.Unlock()
	if tunHandler != nil && tunHandler.generation == generation {
		if tunHandler.apps != nil { tunHandler.apps.SetUnderlay(uint64(network), addresses, losing, internetV6) }
		if tunHandler.overlay != nil { tunHandler.overlay.SetUnderlay(uint64(network), addresses, device, internetV6) }
	}
}

func UpdateAppAccess(enabled bool) {
	defer recoverExport("updateAppAccess")
	tunLock.Lock()
	defer tunLock.Unlock()
	if tunHandler != nil && tunHandler.apps != nil {
		// Serialize policy replacement with resolveOwner, including in-flight JNI.
		tunHandler.mu.Lock()
		defer tunHandler.mu.Unlock()
		tunHandler.packages.Reset()
		tunHandler.apps.SetAccess(enabled)
	}
}

func ManagedZeroTierRoutes(generation int64) string {
	defer recoverExport("managedZeroTierRoutes")
	tunLock.Lock()
	defer tunLock.Unlock()
	if tunHandler == nil || tunHandler.generation != generation || tunHandler.overlay == nil {
		return ""
	}
	return tunHandler.overlay.ManagedRoutes()
}

func ReplaceZeroTierTun(generation int64, fd int32, routes string) bool {
	defer recoverExport("replaceZeroTierTun")
	tunLock.Lock()
	defer tunLock.Unlock()
	if tunHandler == nil || tunHandler.generation != generation || tunHandler.overlay == nil {
		_ = syscall.Close(int(fd))
		return false
	}
	tunHandler.overlay.ReplaceTun(int(fd), routes)
	return true
}

func StopTun() {""",
    ))
    edit(root, "core/mobile/mobile.go", (
        "type TunHandler interface {", "type TunHandler interface {\n\tRoutesChanged() error",
    ), (
        "func (c tunCallbacks) ResolvePackage(uid int) string {",
        "func (c tunCallbacks) RoutesChanged() { _ = c.handler.RoutesChanged() }\n\n"
        "func (c tunCallbacks) ResolvePackage(uid int) string {",
    ), (
        "uid, err := c.handler.ResolveUid(int32(protocol), source, target)\n\tif err != nil {\n\t\treturn -1",
        "uid, err := c.handler.ResolveUid(int32(protocol), source, target)\n\tif err != nil {\n\t\treturn -4",
    ), (
        "func StopTun() {",
        """func UpdateZeroTierNetwork(generation, network int64, addresses, device string, losing, internetV6 bool) {
	core.UpdateZeroTierNetwork(generation, network, addresses, device, losing, internetV6)
}

func UpdateAppAccess(enabled bool) { core.UpdateAppAccess(enabled) }

func ManagedZeroTierRoutes(generation int64) string {
	return core.ManagedZeroTierRoutes(generation)
}

func ReplaceZeroTierTun(generation int64, fd int32, routes string) bool {
	return core.ReplaceZeroTierTun(generation, fd, routes)
}

func StopTun() {""",
    ))
    edit(root, f"{CORE_KOTLIN}/Core.kt", (
        "        resolvePackage: (uid: Int) -> String,",
        "        resolvePackage: (uid: Int) -> String,\n        notifyRoutes: () -> Unit,",
    ), (
        "                override fun resolvePackage(uid: Int): String = resolvePackage(uid)",
        "                override fun resolvePackage(uid: Int): String = resolvePackage(uid)\n"
        "                override fun routesChanged() = notifyRoutes()",
    ), (
        "    fun stopTun() = Mobile.stopTun()",
        """    fun updateZeroTierNetwork(generation: Long, network: Long, addresses: String, device: String, losing: Boolean, internetV6: Boolean) =
        Mobile.updateZeroTierNetwork(generation, network, addresses, device, losing, internetV6)

    fun updateAppAccess(enabled: Boolean) = Mobile.updateAppAccess(enabled)

    fun managedZeroTierRoutes(generation: Long): String? =
        Mobile.managedZeroTierRoutes(generation)?.takeIf { it.isNotEmpty() }

    fun replaceZeroTierTun(generation: Long, fd: Int, routes: String) =
        Mobile.replaceZeroTierTun(generation, fd, routes)

    fun stopTun() = Mobile.stopTun()""",
    ))
    edit(root, "core/Clash.Meta/listener/sing_tun/server.go", (
        "(l *Listener, err error) {\n\tif len(additions) == 0 {",
        "(l *Listener, err error) {\n\tfdAdopted := false\n\tdefer func() {\n"
        "\t\tif err != nil && !fdAdopted && options.FileDescriptor > 0 {\n"
        "\t\t\t_ = os.NewFile(uintptr(options.FileDescriptor), \"mihomo-packets\").Close()\n"
        "\t\t}\n\t}()\n\tif len(additions) == 0 {",
    ), ("\tl.tunIf = tunIf\n", "\tl.tunIf = tunIf\n\tfdAdopted = true\n"))
    shutil.copyfile(HERE / "start_combined.go", root / "core/tun/combined.go")
    observe_zerotier_underlay(root)
    refresh_managed_routes(root)


def observe_zerotier_underlay(root):
    # NetworkObserver now outlives each VPN instance. Keep the DNS debounce
    # and delayed evaluation after onLosing, replaying the link on each start.
    edit(root, NETWORK_KOTLIN, (
        "    @Volatile var dnsList: List<InetAddress> = emptyList(),",
        """    @Volatile var dnsList: List<InetAddress> = emptyList(),
    @Volatile var capabilities: NetworkCapabilities? = null,
    @Volatile var device: String = "",
    @Volatile var internetV6: Boolean = false,
    @Volatile var addresses: List<String> = emptyList(),""",
    ), (
        "object NetworkObserver {",
        """object NetworkObserver {
    private data class Underlay(val network: Network, val addresses: List<String>, val device: String, val internetV6: Boolean, val losing: Boolean)
    @Volatile private var selectedUnderlay: Underlay? = null
    private var generation: Long? = null

    @Synchronized
    fun attach(generation: Long) {
        this.generation = generation
        refreshUnderlay(force = true)
    }

    @Synchronized
    fun detach(generation: Long) {
        if (this.generation == generation) this.generation = null
    }

    private fun refreshUnderlay(force: Boolean = false) {
        val selected = chooseUnderlay(networkInfos.entries.mapNotNull { entry ->
            val info = entry.value
            val caps = info.capabilities ?: return@mapNotNull null
            val losing = info.priorityPenalty > 0
            UnderlayCandidate(
                Underlay(entry.key, info.addresses, info.device, info.internetV6, losing),
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                losing, networkPriority(entry), entry.key.networkHandle,
            )
        })
        if (force || selected != selectedUnderlay) {
            selectedUnderlay = selected
            generation?.let {
                Core.updateZeroTierNetwork(
                    it, selected?.network?.networkHandle ?: 0L, selected?.addresses.orEmpty().joinToString(","),
                    selected?.device.orEmpty(), selected?.losing == true, selected?.internetV6 == true,
                )
            }
        }
    }
""",
    ), (
        "        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {\n"
        "            networkInfos[network]?.dnsList = linkProperties.dnsServers",
        """        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            networkInfos[network]?.capabilities = capabilities
            scheduleUpdateDns()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            networkInfos[network]?.apply {
                dnsList = linkProperties.dnsServers
                device = linkProperties.interfaceName.orEmpty()
                internetV6 = supportsInternetV6(
                    linkProperties.linkAddresses.map { it.address },
                    linkProperties.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address },
                )
                addresses = linkProperties.linkAddresses.mapNotNull {
                    it.address.hostAddress?.substringBefore('%')?.let { host -> host + "/" + it.prefixLength }
                }.distinct().sorted()
            }""",
    ), (
        "    private fun updateDns() {",
        "    private fun updateDns() {\n        refreshUnderlay()",
    ))


def edit_section(root, relative, start, end, replacement):
    text = (root / relative).read_text(encoding="utf-8")
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
        raise ValueError(f"Pinned source section drift in {relative}: {start!r} to {end!r}")
    edit(root, relative, (text[text.index(start):text.index(end)], replacement))


def refresh_managed_routes(root):
    edit(root, VPN_KOTLIN, (
        "import java.util.concurrent.ConcurrentHashMap",
        """import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch""",
    ), (
        "    private var tunRunning = false",
        """    private var tunRunning = false
    private var managedRoutesJob: Job? = null
    private var managedRoutesGeneration: Long? = null""",
    ), (
        "    companion object {", "    companion object {\n        private val tunGeneration = AtomicLong()",
    ), (
        "        // mihomo's own TUN default: 198.18.0.0/15 is benchmarking space no LAN\n"
        '        // uses, and its fake-ip pool starts at .4, past this /30.\n'
        '        private const val IPV4_ADDRESS = "198.18.0.1/30"',
        '        // Keep the P1 addresses reserved by the combined route parser.\n'
        '        private const val IPV4_ADDRESS = "172.19.0.1/30"',
    ), ('"198.18.0.2"', '"172.19.0.2"'), (
        '            if (ipv6) {\n                append(",")\n                append(IPV6_ADDRESS)\n            }',
        '            append(",")\n            append(IPV6_ADDRESS)',
    ), (
        "    private fun handleStart(options: VpnOptions) {\n"
        "        val fd = with(Builder()) {\n"
        "            addAddressAndRoutes(options)\n"
        "            addDnsServers(options)\n"
        "            setMtu(options.tunMtu)\n"
        "            configureAccessControl(options)",
        """    private fun buildTun(options: VpnOptions, managed: List<CIDR>): Pair<Int, TunRoutes> {
        return with(Builder()) {
            val base = mutableListOf<CIDR>()
            addAddressAndRoutes(options, base)
            val routes = TunRoutes(base, managed)
            routes.extra.forEach { addRoute(it.address, it.prefixLength) }
            addDnsServers(options)
            setMtu(1280)""",
    ), (
        '            establish()?.detachFd()\n                ?: error("VPN establishment was rejected by the system")\n        }\n'
        '        synchronized(tunLock) {',
        """            establish()?.detachFd()?.let { it to routes }
                ?: error("VPN establishment was rejected by the system")
        }
    }

    private fun handleStart(options: VpnOptions) {
        val zeroTier = ZeroTierNetworks.load(this)
        val policy = ProxyAccessControl(options.accessControlProps, packageName)
        val generation = tunGeneration.incrementAndGet()
        val changes = Channel<Unit>(Channel.CONFLATED)
        val combinedSettings = JSONObject()
            .put("networks", JSONArray(zeroTier.json))
            .put("generation", generation)
            .put("publicIPv6", options.ipv6)
            .put("proxyAccessControl", policy.enabled)
            .put("mtu", 1280)
            .put("congestion-controller", options.congestionController.orEmpty())
        synchronized(tunLock) {
            val (fd, routes) = buildTun(options, zeroTier.routes)
            managedRoutesGeneration = generation
            access = policy""",
    ), (
        "                        resolvePackage = this::resolvePackage,",
        "                        resolvePackage = this::resolvePackage,\n"
        "                        notifyRoutes = { changes.trySend(Unit) },",
    ), (
        "                        options = options.tunOptions,",
        """                        options = combinedSettings
                            .put("tunRoutes", JSONArray(routes.prefixes()))
                            .put("baseRoutes", JSONArray(routes.basePrefixes())).toString(),""",
    ), (
        '                ) { "Core rejected the tun file descriptor" }',
        '                ) { "Core rejected the tun file descriptor" }\n'
        "                NetworkObserver.attach(generation)\n"
        "                if (zeroTier.hasNetworks) watchManagedRoutes(generation, options, routes, changes)",
    ), (
        "    private fun Builder.addAddressAndRoutes(options: VpnOptions) {",
        """    private fun watchManagedRoutes(
        generation: Long, options: VpnOptions, initial: TunRoutes, changes: Channel<Unit>,
    ) {
        managedRoutesJob?.cancel()
        managedRoutesJob = CoroutineScope(Dispatchers.Default).launch {
            var installed = initial
            var lastRoutes: String? = null
            // One queue per generation. Callbacks only signal, never enter
            // tunLock or call back into Go. Reconcile missed signals as well.
            changes.trySend(Unit)
            while (isActive) {
                withTimeoutOrNull(30_000L) { changes.receive() }
                try {
                    synchronized(tunLock) {
                        if (managedRoutesGeneration != generation) return@launch
                        val json = Core.managedZeroTierRoutes(generation) ?: return@launch
                        if (json == lastRoutes) return@synchronized
                        val wanted = ZeroTierNetworks.managedRoutes(json)
                        if (installed.needsReplacement(wanted)) {
                            val (fd, updated) = buildTun(options, wanted)
                            val extra = JSONObject().put("routes", JSONArray(updated.prefixes()))
                                .put("base", JSONArray(updated.basePrefixes())).toString()
                            if (!Core.replaceZeroTierTun(generation, fd, extra)) return@launch
                            installed = updated
                        }
                        lastRoutes = json
                    }
                } catch (error: Exception) {
                    GlobalState.log("Unable to update ZeroTier routes: $error")
                    delay(2000)
                    changes.trySend(Unit)
                }
            }
        }
    }

    private fun Builder.addAddressAndRoutes(options: VpnOptions, base: MutableList<CIDR>) {""",
    ), (
        "            routes = options::getIpv4RouteAddress,", "            base = base,\n            routes = options::getIpv4RouteAddress,",
    ), (
        """        if (options.ipv6) {
            try {
                val ipv6Address = IPV6_ADDRESS.toCIDR()
                addAddress(ipv6Address.address, ipv6Address.prefixLength)
            } catch (_: Exception) {
                GlobalState.log("IPv6 VPN address is not supported")
            }
            addRoutes(
                routes = options::getIpv6RouteAddress,""",
        """        // Replacing a TUN rebinds VpnService even if the VPN network stays
        // the same. Keep both virtual families across physical handovers.
        val ipv6Address = IPV6_ADDRESS.toCIDR()
        addAddress(ipv6Address.address, ipv6Address.prefixLength)
        if (!options.ipv6) {
            // Capture IPv6 for ZeroTier and verified direct apps only.
            addRoute(NET_ANY6, 0)
            base.add(CIDR(java.net.InetAddress.getByName(NET_ANY6), 0))
        } else {
            addRoutes(
                base = base,
                routes = options::getIpv6RouteAddress,""",
    ), (
        "    private fun Builder.addRoutes(\n", "    private fun Builder.addRoutes(\n        base: MutableList<CIDR>,\n",
    ), (
        "        val routeList = runCatching(routes).getOrNull()",
        """        fun addDefault() {
            addRoute(fallbackAddress, 0)
            base.add(CIDR(java.net.InetAddress.getByName(fallbackAddress), 0))
        }
        val routeList = runCatching(routes).getOrNull()""",
    ), ("            addRoute(fallbackAddress, 0)\n            return", "            addDefault()\n            return"),
        ("            addRoute(fallbackAddress, 0)\n        }", "            addDefault()\n        }"),
        ("                addRoute(route.address, route.prefixLength)\n", "                addRoute(route.address, route.prefixLength)\n                base.add(route)\n"),
        ("        if (tunRunning) {\n            Core.stopTun()", """        if (tunRunning) {
            managedRoutesGeneration?.let { NetworkObserver.detach(it) }
            managedRoutesGeneration = null
            managedRoutesJob?.cancel()
            managedRoutesJob = null
            Core.stopTun()"""),
    )


def add_network_profiles(root, networks):
    service = root / VPN_KOTLIN
    shutil.copyfile(HERE / "ZeroTierNetworks.kt", service.with_name("ZeroTierNetworks.kt"))
    shutil.copyfile(HERE / "TunRoutes.kt", service.with_name("TunRoutes.kt"))
    assets = root / "android/service/src/main/assets"
    assets.mkdir(parents=True, exist_ok=True)
    defaults = [{"id": network, "routes": [str(prefix) for prefix in prefixes]}
                for network, prefixes in networks.items()]
    (assets / "zerotier-networks.json").write_text(json.dumps(defaults) + "\n", encoding="utf-8")
    profile_dir = root / "lib/views/profiles"
    for name in PROFILE_FILES:
        shutil.copyfile(HERE / name, profile_dir / name)
    edit(root, "lib/views/profiles/profiles.dart", (
        "import 'preview.dart';\n",
        "import 'preview.dart';\nimport 'zerotier_networks.dart';\n",
    ), (
        "  bool _isUpdating = false;\n",
        "  bool _isUpdating = false;\n  bool _showNetworks = false;\n",
    ), (
        "        final picker = widget.picker;\n        return Scaffold(\n",
        """        final picker = widget.picker;
        Widget? sectionBar;
        if (system.isAndroid && !picker) {
          ref.listen(currentPageLabelProvider, (previous, next) {
            if (previous != PageLabel.profiles && next == PageLabel.profiles && _showNetworks) {
              setState(() => _showNetworks = false);
            }
          });
          sectionBar = Padding(
            padding: context.listInsets.page(top: 4).copyWith(bottom: 12),
            child: SegmentedControl<bool>(
              size: TonalButtonSize.section,
              stretches: true,
              segments: [
                (false, appLocalizations.profiles),
                (true, zeroTierNetworksLabel(context)),
              ],
              value: _showNetworks,
              onChanged: (value) => setState(() => _showNetworks = value),
            ),
          );
          if (_showNetworks) {
            return ZeroTierNetworksView(
              header: sectionBar,
              visible: ref.watch(currentPageLabelProvider) == PageLabel.profiles,
            );
          }
        }
        return Scaffold(
          header: sectionBar,
""",
    ))
    edit(root, "android/app/src/main/kotlin/com/follow/clash/plugins/AppPlugin.kt", (
        "import io.flutter.plugin.common.MethodChannel\n",
        "import com.follow.clash.service.ZeroTierNetworks\nimport io.flutter.plugin.common.MethodChannel\n",
    ), (
        "        when (call.method) {\n            \"watchNetwork\" -> {",
        "        when (call.method) {\n"
        '            "getZeroTierNetworks", "setZeroTierNetworks" -> {\n'
        "                try {\n"
        '                    val context = checkNotNull(activity) { "App is not attached to an activity" }\n'
        '                    val snapshot = if (call.method == "getZeroTierNetworks") {\n'
        "                        ZeroTierNetworks.load(context)\n"
        "                    } else {\n"
        "                        ZeroTierNetworks.save(context, call.arguments as String)\n"
        "                    }\n"
        "                    result.success(snapshot.json)\n"
        "                } catch (error: Exception) {\n"
        '                    result.error("zerotier_config", error.message, null)\n'
        "                }\n"
        "            }\n\n"
        '            "watchNetwork" -> {',
    ))


def install_fakeip_leases(root):
    """All Android DNS pools use the same lease rules, including memory-only profiles."""
    base = Path("core/Clash.Meta")
    pool = base / "component/fakeip/pool.go"
    shutil.copyfile(HERE / "fakeip_leases.go", root / pool.with_name("flclashzt_leases.go"))
    edit(root, pool, (
        '\t"strings"', '\t"strings"\n\t"time"',
    ), (
        '\t"github.com/metacubex/mihomo/component/profile/cachefile"\n', '',
    ), (
        "type Pool struct {", "type Pool struct {\n\tmanaged *managedPool",
    ), (
        "type Options struct {", "type Options struct {\n\tManaged bool\n\tAnswerTTL int",
    ), (
        "func (p *Pool) Lookup(host string) netip.Addr {",
        "func (p *Pool) Lookup(host string) netip.Addr {\n"
        "\tif p.managed != nil { ip, _ := p.LookupChecked(host); return ip }",
    ), (
        "func (p *Pool) LookBack(ip netip.Addr) (string, bool) {",
        "func (p *Pool) LookBack(ip netip.Addr) (string, bool) {\n"
        "\tif p.managed != nil { return p.reverse(ip, true) }",
    ), (
        "func (p *Pool) Exist(ip netip.Addr) bool {",
        "func (p *Pool) Exist(ip netip.Addr) bool {\n"
        "\tif p.managed != nil { _, ok := p.reverse(ip, false); return ok }",
    ), (
        "func (p *Pool) CloneFrom(o *Pool) {",
        "func (p *Pool) CloneFrom(o *Pool) {\n"
        "\tif p.managed != nil || o.managed != nil { return }",
    ), (
        "func (p *Pool) FlushFakeIP() error {",
        "func (p *Pool) FlushFakeIP() error {\n\tif p.managed != nil { return p.flushBook() }",
    ), (
        """	if options.Persistence {
		pool.store = newCachefileStore(cachefile.Cache(), options.IPNet)
	} else {
		pool.store = newMemoryStore(options.Size)
	}

	pool.restoreState()""",
        """	if options.Managed || options.Persistence {
		hold := minimumHold
		if options.AnswerTTL > 0 && uint64(options.AnswerTTL) <= 0xffffffff {
			if ttl := time.Duration(options.AnswerTTL)*time.Second; ttl > hold { hold = ttl }
		}
		pool.managed = &managedPool{persistent: options.Persistence, hold: hold}
	} else {
		pool.store = newMemoryStore(options.Size)
	}""",
    ))
    edit(root, base / "config/config.go", (
        "Profile: RawProfile{\n\t\t\tStoreSelected: true,",
        "Profile: RawProfile{\n\t\t\tStoreSelected: true,\n\t\t\tStoreFakeIP: true,",
    ), *[(
        f"IPNet:       dnsCfg.{field},\n\t\t\t\tSize:        1000,",
        f"IPNet:       dnsCfg.{field},\n\t\t\t\tManaged: true,\n\t\t\t\tAnswerTTL: cfg.FakeIPTTL,",
    ) for field in ("FakeIPRange", "FakeIPRange6")])
    edit(root, base / "dns/middleware.go", *[(
        f"ip := {name}.Lookup(host)",
        f"ip, err := {name}.LookupChecked(host)\n\t\t\t\tif err != nil {{ return nil, err }}",
    ) for name in ("fakePool", "fakePool6")])
    edit(root, base / "dns/enhancer.go", (
        "if mapping := h.mapping; mapping != nil {\n\t\tif host, existed := h.mapping.Get(ip);",
        "if h.IsFakeIP(ip) { return \"\", false }\n"
        "\tif mapping := h.mapping; mapping != nil {\n\t\tif host, existed := h.mapping.Get(ip);",
    ))


def proxy_access_control(root):
    service = root / VPN_KOTLIN
    shutil.copyfile(HERE / "ProxyAccessControl.kt", service.with_name("ProxyAccessControl.kt"))
    edit_section(root, VPN_KOTLIN, "    private val uidPackageNameMap", "    private val VpnOptions.tunAddress",
                 """    private fun resolveUid(protocol: Int, source: InetSocketAddress, target: InetSocketAddress): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        return try {
            val manager = connectivity ?: return -3
            val first = manager.getConnectionOwnerUid(protocol, source, target)
            // UDP retries run outside the shared Android lookup slots.
            if (first >= 0 || protocol == android.system.OsConstants.IPPROTO_UDP) first else {
                android.os.SystemClock.sleep(4)
                manager.getConnectionOwnerUid(protocol, source, target)
            }
        } catch (_: SecurityException) {
            -2
        }
    }

    private fun resolvePackage(uid: Int): String {
        // One bounded cache in the calling core, invalidated on every policy change.
        val packages = packageManager.getPackagesForUid(uid).orEmpty()
        return JSONObject()
            .put("packageName", packages.firstOrNull().orEmpty())
            .put("bypassProxy", access?.bypassesProxy(packages) == true)
            .toString()
    }

""")
    # The VPN must see every app before classification. A system-wide HTTP
    # proxy would divert requests before they reach our shared TUN.
    edit_section(root, VPN_KOTLIN, "            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && options.systemProxy)",
                 "            establish()?.detachFd()", "")
    edit_section(root, VPN_KOTLIN, "    private fun Builder.configureAccessControl", "    override fun start()", "")
    edit(root, VPN_KOTLIN, (
        "    companion object {",
        """    companion object {
        @Volatile private var access: ProxyAccessControl? = null

        @Synchronized
        fun updateAccess(options: VpnOptions) {
            val previous = access ?: return
            if (previous.options == options.accessControlProps) return
            val next = ProxyAccessControl(options.accessControlProps, GlobalState.application.packageName)
            access = next
            Core.updateAppAccess(next.enabled)
        }
""",
    ), (
        "            tunRunning = false", "            tunRunning = false\n            access = null",
    ), *[(f"import {unused}\n", "") for unused in (
        "android.content.pm.PackageManager", "android.net.ProxyInfo", "com.follow.clash.common.AccessControlMode",
        "com.follow.clash.service.models.tunMtu", "com.follow.clash.service.models.tunOptions",
    )])
    edit(root, Path(APP_STATE).with_name("ServiceState.kt"), (
        "    fun syncSharedState(state: SharedState) = machine.syncSharedState(state)",
        """    fun syncSharedState(state: SharedState) {
        machine.syncSharedState(state)
        state.vpnOptions?.let { com.follow.clash.service.VpnService.updateAccess(it) }
    }""",
    ))
    edit(root, "lib/manager/vpn_manager.dart", (
        "            running != next) {",
        "            running.copyWith(accessControlProps: next.accessControlProps) != next) {",
    ))
    shutil.copyfile(HERE / "physical_android.go", root / "core/tun/physical_android.go")
    sing = "core/Clash.Meta/listener/sing_tun"
    for name in ("app_router.go", "direct_dns.go", "direct_health.go", "udp_owner.go", "tcp_dial.go"):
        shutil.copyfile(HERE / name, root / sing / name)
    edit(root, "core/tun/tun.go", (
        "func Start(fd int, stack, address, dns, rawOptions string) *sing_tun.Listener {",
        "func Start(fd int, stack, address, dns, rawOptions string, apps *sing_tun.AppRouter) *sing_tun.Listener {",
    ), (
        "sing_tun.New(options, tunnel.Tunnel)", "sing_tun.NewWithApps(options, tunnel.Tunnel, apps)",
    ))
    signature = "func New(options LC.Tun, tunnel C.Tunnel, additions ...inbound.Addition) (l *Listener, err error) {"
    edit(root, f"{sing}/server.go", (
        signature, signature + "\n\treturn NewWithApps(options, tunnel, nil, additions...)\n}\n\n"
        "func NewWithApps(options LC.Tun, tunnel C.Tunnel, apps *AppRouter, additions ...inbound.Addition) (l *Listener, err error) {",
    ), (
        "type ListenerHandler struct {", "type ListenerHandler struct {\n\tapps *AppRouter",
    ), (
        "handler := &ListenerHandler{", "handler := &ListenerHandler{\n\t\tapps: apps,",
    ))
    edit(root, f"{sing}/dns.go", (
        "func (h *ListenerHandler) ShouldHijackDns(",
        "func (h *ListenerHandler) systemDNS(dst netip.AddrPort) bool {\n"
        "\tif dst.Port()!=53 { return false }\n"
        "\tfor _,p := range h.Inet4Address { if dst.Addr()==p.Addr().Next() {return true} }\n"
        "\tfor _,p := range h.Inet6Address { if dst.Addr()==p.Addr().Next() {return true} }\n"
        "\treturn false\n}\n\nfunc (h *ListenerHandler) ShouldHijackDns(",
    ), (
        "func (h *ListenerHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {",
        "func (h *ListenerHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {\n"
        "\tif h.apps!=nil && !h.systemDNS(metadata.Destination.AddrPort()) {\n"
        "\t\tif handled,err:=h.apps.tcp(conn,metadata);handled{return err}\n\t}",
    ), (
        "func (h *ListenerHandler) NewPacket(ctx context.Context, key netip.AddrPort, buffer *buf.Buffer, metadata M.Metadata, init func(natConn network.PacketConn) network.PacketWriter) {",
        "func (h *ListenerHandler) NewPacket(ctx context.Context, key netip.AddrPort, buffer *buf.Buffer, metadata M.Metadata, init func(natConn network.PacketConn) network.PacketWriter) {\n"
        "\tif h.apps!=nil && !h.systemDNS(metadata.Destination.AddrPort()) {\n"
        "\t\tif h.apps.state.Load().enabled {\n"
        "\t\t\th.apps.enqueue(appPacket{metadata, buffer, init, func(){h.normalPacket(ctx,key,buffer,metadata,init)}})\n\t\t\treturn\n\t\t}\n"
        "\t\tif h.apps.blocked(metadata.Destination.Addr){buffer.Release();return}\n\t}\n"
        "\th.normalPacket(ctx,key,buffer,metadata,init)\n}\n\n"
        "func (h *ListenerHandler) normalPacket(ctx context.Context, key netip.AddrPort, buffer *buf.Buffer, metadata M.Metadata, init func(natConn network.PacketConn) network.PacketWriter) {",
    ))
    edit(root, f"{sing}/prepare.go", (
        "if h.DisableICMPForwarding ||", "if (h.apps != nil && h.apps.blocked(destination.Addr)) || h.DisableICMPForwarding ||",
    ))
    edit(root, "core/Clash.Meta/tunnel/connection.go", (
        '\t"sync"\n', '\t"sync"\n\t"sync/atomic"\n',
    ), (
        "type packetSender struct {", "var fullSenderDrops atomic.Uint64\n\ntype packetSender struct {",
    ), (
        "\t\tpacket.Drop() // chan is full", '\t\tpacket.Drop() // chan is full\n'
        '\t\tif n:=fullSenderDrops.Add(1); n==1 || n%256==0 { log.Warnln("UDP sender queue full (drops=%d)",n) }',
    ))
    update_proxy_access_control_labels(root)


def update_proxy_access_control_labels(root):
    descriptions = {
        "en": (
            "Only selected apps can use the Clash proxy. ZeroTier routes apply to all apps.",
            "Selected apps connect directly to the internet and can still use ZeroTier routes.",
        ),
        "es": (
            "Solo las aplicaciones seleccionadas pueden usar el proxy de Clash. Todas pueden usar ZeroTier.",
            "Las aplicaciones seleccionadas se conectan directamente a Internet y pueden seguir usando ZeroTier.",
        ),
        "fr": (
            "Seules les applications sélectionnées utilisent le proxy Clash. Toutes ont accès à ZeroTier.",
            "Les applications sélectionnées se connectent directement à Internet et gardent accès à ZeroTier.",
        ),
        "ko": (
            "선택한 앱만 Clash 프록시를 사용할 수 있습니다. 모든 앱이 ZeroTier를 사용할 수 있습니다.",
            "선택한 앱은 인터넷에 직접 연결되며 ZeroTier를 계속 사용할 수 있습니다.",
        ),
        "zh": (
            "仅选中应用可使用 Clash 代理。所有应用仍可使用 ZeroTier 路由。",
            "选中应用访问公网时直连，仍可使用 ZeroTier 路由。",
        ),
        "ja": (
            "選択したアプリのみ Clash プロキシを使用できます。ZeroTier ルートはすべてのアプリで利用できます。",
            "選択したアプリはインターネットに直接接続し、ZeroTier ルートも利用できます。",
        ),
        "ru": (
            "Только выбранные приложения могут использовать прокси Clash. Маршруты ZeroTier доступны всем приложениям.",
            "Выбранные приложения подключаются к интернету напрямую и могут использовать маршруты ZeroTier.",
        ),
    }
    keys = ("accessControlAllowDesc", "accessControlNotAllowDesc")
    for locale, messages in descriptions.items():
        arb = f"arb/intl_{locale}.arb"
        original = json.loads((root / arb).read_text(encoding="utf-8"))
        if not isinstance(original, dict) or not all(isinstance(original.get(key), str) for key in keys):
            raise ValueError(f"Pinned Access Control messages changed in {arb}")
        literals = [(json.dumps(original[key], ensure_ascii=False), json.dumps(message, ensure_ascii=False))
                    for key, message in zip(keys, messages)]
        edit(root, arb, *literals)
        edit(root, f"lib/l10n/l10n_{locale}.dart", *((f"'{original[key]}'", f"'{message}'")
                                                       for key, message in zip(keys, messages)))


def apply_quick_launch(root):
    # ServiceStateMachine now publishes STARTED only when the service actually runs.
    # Keep the transparent Activity alive until that transition (or failure).
    base = Path(APP_STATE).parent
    shutil.copyfile(HERE / "QuickLaunch.kt", root / base / "QuickLaunch.kt")
    edit(root, base / "QuickActionActivity.kt", (
        "import com.follow.clash.common.GlobalState\n", "",
    ), (
        "import kotlinx.coroutines.launch\n", "",
    ), (
        "    override fun onCreate(savedInstanceState: Bundle?) {\n"
        "        super.onCreate(savedInstanceState)\n        handle(intent)\n        finish()",
        "    private val quickLaunch = QuickLaunch(this)\n\n"
        "    override fun onCreate(savedInstanceState: Bundle?) {\n"
        "        super.onCreate(savedInstanceState)\n"
        "        if (savedInstanceState == null) handle(intent) else finish()",
    ), (
        "it.action == intent.action } ?: return", "it.action == intent.action } ?: return finish()",
    ), (
        "        GlobalState.launch {", "        quickLaunch.dispatch {",
    ))
    # Previously pinned launcher shortcuts have an explicit component.
    edit(root, "android/app/src/main/AndroidManifest.xml", (
        '        <service\n            android:name=".TileService"',
        '        <activity-alias android:name="com.follow.clash.TempActivity"\n'
        '            android:targetActivity=".QuickActionActivity" android:exported="true" />\n\n'
        '        <service\n            android:name=".TileService"',
    ))
    # Native cold start already suspends. A warm start delegates to Flutter, so the
    # method reply must await setRunning instead of merely acknowledging dispatch.
    edit(root, base / "ServiceStateHost.kt", ("    fun handleStart()", "    suspend fun handleStart()"))
    edit(root, "android/tests/app/ServiceStateMachineTest.kt", (
        "    override fun handleStart()", "    override suspend fun handleStart()",
    ))
    edit(root, base / "plugins/TilePlugin.kt", (
        "import com.follow.clash.invokeMethodOnMainThread", "import com.follow.clash.QuickLaunch",
    ), (
        '    fun handleStart() {\n        channel.invokeMethodOnMainThread("start")',
        "    suspend fun handleStart() {\n        QuickLaunch.startFlutter(channel)",
    ))
    edit(root, "lib/plugins/tile.dart", (
        "  void onStart() {}", "  FutureOr<void> onStart() {}",
    ), (
        "            listener.onStart();", "            await listener.onStart();",
    ))
    edit(root, "lib/manager/tile_manager.dart", (
        "    unawaited(ref.read(setupActionProvider.notifier).setRunning(true));",
        "    final start = ref.read(setupActionProvider.notifier).setRunning(true);",
    ), (
        "    super.onStart();", "    await start;\n    await super.onStart();",
    ))


def configure_backup(root):
    # Keep normal app upgrades and manual exports independent of Android restore.
    main = root / "android/app/src/main"
    edit(main, "AndroidManifest.xml", (
        "    <application\n",
        '    <application\n'
        '        android:fullBackupContent="@xml/zt_backup"\n'
        '        android:dataExtractionRules="@xml/zt_extraction"\n',
    ))
    xml = main / "res/xml"
    xml.mkdir(parents=True, exist_ok=True)
    excludes = (
        ("file", "embedded-zerotier"),
        ("file", "cache.db"),
        ("file", "zerotier-networks.json"),
        ("external", "zt-diagnostics"),
    )

    def rules(tag, indent=""):
        entries = "".join(
            f'{indent}    <exclude domain="{domain}" path="{path}" />\n'
            for domain, path in excludes
        )
        return f"{indent}<{tag}>\n{entries}{indent}</{tag}>\n"

    modern = ("<data-extraction-rules>\n" + rules("cloud-backup", "    ")
              + rules("device-transfer", "    ") + "</data-extraction-rules>\n")
    for filename, contents in (("zt_backup.xml", rules("full-backup-content")),
                               ("zt_extraction.xml", modern)):
        with (xml / filename).open("x", encoding="utf-8", newline="\n") as out:
            out.write(contents)


def configure_app(root, application_id):
    configure_backup(root)
    # gomobile uses clang++ for the ZeroTier bridge. Keep the NDK runtime
    # inside libclash.so, as the pre-gomobile build did.
    edit(root, "build_config.yaml", (
        'go_ldflags: "-w -s"', 'go_ldflags: "-w -s -extldflags=-static-libstdc++"',
    ))
    edit(root, "android/app/build.gradle.kts", (
        'applicationId = "com.follow.clash"', f'applicationId = "{application_id}"',
    ), ('                applicationIdSuffix = ".dev"\n', ""))
    edit(root, "android/common/src/main/res/values/strings.xml", (
        '<string name="app_name">FlClash</string>', f'<string name="app_name">{APP_NAME}</string>',
    ))
    edit(root, "lib/common/constant.dart", ("const appName = 'FlClash';", f"const appName = '{APP_NAME}';"))
    # Preserve user-selected palette and custom colors through the upstream UI migration.
    edit(root, "lib/common/migration.dart", (
        "import 'package:fl_clash/common/constant.dart';\n", "",
    ), (
        "import 'package:prism_ui/color.dart';\n", "",
    ), (
        "    1: _resetThemeColors,", "    1: _keepPalette,",
    ), (
        "    3: _followSystemColors,", "    3: _keepPalette,",
    ))
    migration = root / "lib/common/migration.dart"
    text = migration.read_text(encoding="utf-8")
    edit(root, "lib/common/migration.dart",
         (text[text.index("Config _resetThemeColors("):text.index("// The standard glass")],
          "Config _keepPalette(Config config) => config;\n\n"),
         (text[text.index("const _formerSystemColors ="):text.index("// Releases stored sidebar blur")], ""))
    # Windows NDK r28c omits libclang. Allow bindgen to use a host LLVM installation.
    edit(root, "plugins/rust_api/hook/build.dart", (
        "  final llvmRoot = File.fromUri(compiler).parent.parent;",
        '''  final llvmRoot = File.fromUri(compiler).parent.parent;
  final host = Platform.environment['LIBCLANG_PATH'];
  if (Platform.isWindows && host != null && host.isNotEmpty) {
    final root = llvmRoot.path.replaceAll('\\\\', '/');
    final target = rustTargetTriple(input.config.code);
    final sysroot = '$root/sysroot';
    final resources = Directory('$root/lib/clang').listSync().whereType<Directory>()
        .singleWhere((dir) => File('${dir.path}/include/stdbool.h').existsSync());
    final resourcePath = resources.path.replaceAll('\\\\', '/');
    return {
      'LIBCLANG_PATH': host,
      'BINDGEN_EXTRA_CLANG_ARGS_$target':
          '--sysroot="$sysroot" -I"$sysroot/usr/include/$target" -resource-dir="$resourcePath"',
    };
  }''',
    ))
    # The upstream updater cannot install over our independently signed app.
    edit(root, "lib/bootstrap.dart", (
        "    unawaited(_container.read(commonActionProvider.notifier).autoCheckUpdate());", "",
    ))
    path = "lib/views/about.dart"
    text = (root / path).read_text(encoding="utf-8")

    def span(start, end):
        if text.count(start) != 1 or text.count(end) != 1:
            raise ValueError(f"Pinned source anchor drift in {path}: {start!r} or {end!r}")
        return text[text.index(start):text.index(end, text.index(start))]

    edit(root, path, (span("  Future<void> _checkUpdate(", "  Widget _buildLinkItem({"), ""),
         (span("          generateSection(\n            title: appLocalizations.update,",
               "          generateSection(\n            title: appLocalizations.more,"), ""),
         (span("            isCheckingUpdate: isLoading,", "            onEnterDeveloperMode: () {"), ""),
         ("    final badgeRowHeight = _GlyphBadge.rowHeightOf(context);\n", ""),
         ("  final bool isCheckingUpdate;\n  final VoidCallback onCheckUpdate;\n", ""),
         ("    required this.isCheckingUpdate,\n    required this.onCheckUpdate,\n", ""),
         ("          const SizedBox(height: 20),\n          TonalButton(\n"
          "            size: TonalButtonSize.bar,\n            glyph: AppGlyphs.sync,\n"
          "            label: appLocalizations.checkUpdate,\n"
          "            onPressed: isCheckingUpdate ? null : onCheckUpdate,\n          ),\n", ""),
         (span("  /// A row with a subtitle", "  @override\n  Widget build(BuildContext context) {\n    final colorScheme = context.colorScheme;\n    return DecoratedBox("), ""))


def trace_neighbor_hints(zerotier):
    # Correlate only explicitly armed solicitations, before armor changes the ID.
    shutil.copyfile(HERE / "overlay/hint_trace.hpp", zerotier / "node/hint_trace.hpp")
    edit(zerotier, "node/Switch.hpp", (
        "#include <list>", '#include <list>\n#include "hint_trace.hpp"',
    ), (
        "Switch(const RuntimeEnvironment* renv);",
        "Switch(const RuntimeEnvironment* renv);\n\tHintTrace flClashHints;",
    ))
    edit(zerotier, "node/Peer.cpp", (
        "\t_lastReceive = now;\n",
        "\t_lastReceive = now;\n\tRR->sw->flClashHints.received(address().toInt(), hops);\n",
    ))
    # Capture wire IDs after armor. Queue tracking uses the original ID.
    signature = ("void _sendViaSpecificPath(void* tPtr, SharedPtr<Peer> peer, SharedPtr<Path> viaPath, "
                 "uint16_t userSpecifiedMtu, int64_t now, Packet& packet, bool encrypt, int32_t flowId")
    edit(zerotier, "node/Switch.hpp", (signature + ");", signature + ", unsigned route=HintTrace::Direct, uint64_t upstream=0);"))
    definition = signature.replace("void _", "void Switch::_")
    edit(zerotier, "node/Switch.cpp", (definition + ")", definition + ", unsigned route, uint64_t upstream)"),
         ("if ((! relay) || (! (viaPath = relay->getAppropriatePath(now, false, flowId)))) {",
          "if (relay) rootID = relay->address().toInt();\n"
          "\t\t\t\tif ((! relay) || (! (viaPath = relay->getAppropriatePath(now, false, flowId)))) {"))
    edit(zerotier, "node/IncomingPacket.cpp", (
        "const SharedPtr<Peer> rendezvousWith(RR->topology->getPeer(tPtr, with));",
        "const SharedPtr<Peer> rendezvousWith(RR->topology->getPeer(tPtr, with));\n"
        "\t\tRR->sw->flClashHints.note(with.toInt(), RR->node->now(), packetId(), HintTrace::Rendezvous, "
        "_path->address().isV4(), 0, 0);",
    ))
    # Only accept a parsed recommendation after the upstream and SDK path checks.
    guard = "if (RR->node->shouldUsePathForZeroTierTraffic(tPtr, with, _path->localSocket(), atAddr)) {"
    edit(zerotier, "node/IncomingPacket.cpp", (guard, guard + """
                    if (atAddr.ipScope() == InetAddress::IP_SCOPE_GLOBAL)
                        RR->sw->flClashHints.offer(with.toInt(), RR->node->now(), atAddr.rawIpData(), addrlen, port);"""))
    for send, kind in [
        ("RR->node->putPacket(tPtr, RR->node->lowBandwidthModeEnabled() ? localSocket : -1, atAddress, outp.data(), outp.size())", "Hello"),
        ("RR->node->putPacket(tPtr, localSocket, atAddress, outp.data(), outp.size())", "Echo"),
        ("path->send(RR, tPtr, outp->data(), outp->size(), now)", "Push"),
    ]:
        fields = ("outp->packetId(), HintTrace::Push, path->address().isV4(), hops ? HintTrace::Relay : HintTrace::Direct"
                  if kind == "Push" else f"outp.packetId(), HintTrace::{kind}, atAddress.isV4(), HintTrace::Direct")
        receipt = "\n\t\tRR->sw->flClashHints.helloSubmitted = wireOK;" if kind == "Hello" else ""
        edit(zerotier, "node/Peer.cpp", (send + ";", f"const bool wireOK = {send};{receipt}\n"
            f"\t\tRR->sw->flClashHints.note(address().toInt(), now, {fields}, wireOK ? 1 : 2);"))
    edit(zerotier, "node/Peer.cpp", (
        "RR->sw->flClashHints.received(address().toInt(), hops);",
        """RR->sw->flClashHints.received(address().toInt(), hops);
    if (!RR->sw->flClashHints.windows.empty()) {
        const unsigned kind = verb == Packet::VERB_FRAME || verb == Packet::VERB_EXT_FRAME ? HintTrace::Frame :
            verb == Packet::VERB_MULTICAST_FRAME ? HintTrace::Multicast :
            verb == Packet::VERB_HELLO ? HintTrace::Hello : verb == Packet::VERB_ECHO ? HintTrace::Echo :
            verb == Packet::VERB_PUSH_DIRECT_PATHS ? HintTrace::Push :
            verb == Packet::VERB_OK ? ((inReVerb == Packet::VERB_HELLO || inReVerb == Packet::VERB_ECHO) ?
                HintTrace::HandshakeAck : HintTrace::Ack) : HintTrace::Control;
        RR->sw->flClashHints.note(address().toInt(), now, packetId, kind, path->address().isV4(),
            hops ? HintTrace::Relay : HintTrace::Direct, 0);
    }"""))
    before = {
        "delete selectedQueueToDropFrom->q.front();":
            "flClashHints.dropped(selectedQueueToDropFrom->q.front()->packet.packetId());",
        "_txQueue.pop_front();": "flClashHints.dropped(_txQueue.front().packet.packetId());",
        "_txQueue.push_back(TXQueueEntry(dest,": "flClashHints.queued(packet.packetId());",
        "if (! (viaPath = peer->getAppropriatePath(now, true, flowId))) {": "hintRoute = HintTrace::Expired;",
        "_sendViaSpecificPath(tPtr, peer, viaPath, userSpecifiedMtu, now, packet, encrypt, flowId);":
            "flClashHints.route(packet.packetId(), hintRoute);",
        "packet.setFragmented(chunkSize < packet.size());": "const auto hintPacket = packet.packetId(); const auto hintVerb = packet.verb();",
    }
    after = {
        "if (! selectedQueue) {": "flClashHints.dropped(packet.packetId());",
        "Packet outp(toZT, RR->identity.address(), Packet::VERB_FRAME);":
            "if (flClashHints.armed) flClashHints.capture(toZT.toInt(), outp.packetId());",
        "else if ((now - txi->creationTime) > ZT_TRANSMIT_QUEUE_TIMEOUT) {":
            "flClashHints.dropped(txi->packet.packetId());",
        "viaPath = peer->getAppropriatePath(now, false, flowId);":
            "uint64_t rootID = 0; unsigned hintRoute = viaPath ? HintTrace::Direct : HintTrace::Relay;",
    }
    edit(zerotier, "node/Switch.cpp",
         *((key, code + "\n\t" + key) for key, code in before.items()),
         *((key, key + "\n\t" + code) for key, code in after.items()),
         *((prefix + "q->q.pop_front();\t// drop",
            prefix + "flClashHints.dropped(q->q.front()->packet.packetId());" + prefix + "q->q.pop_front();\t// drop")
           for prefix in ("\n\t\t", "\n\t\t\t")), (
             "if (viaPath->send(RR, tPtr, packet.data(), chunkSize, now)) {",
             "const bool submitted = viaPath->send(RR, tPtr, packet.data(), chunkSize, now);\n"
             "    if (!flClashHints.windows.empty()) flClashHints.note(peer->address().toInt(), now, packet.packetId(), "
             "flClashHints.tracking(hintPacket) ? HintTrace::Solicitation : "
             "hintVerb == Packet::VERB_MULTICAST_FRAME ? HintTrace::Multicast : "
             "(hintVerb == Packet::VERB_FRAME || hintVerb == Packet::VERB_EXT_FRAME) ? HintTrace::Frame : HintTrace::Control, "
             "viaPath->address().isV4(), route, submitted ? 1 : 2, upstream);\n"
             "\tflClashHints.sent(hintPacket, submitted);\n\tif (submitted) {",
         ))

    call = "_sendViaSpecificPath(tPtr, peer, viaPath, userSpecifiedMtu, now, packet, encrypt, flowId"
    edit(zerotier, "node/Switch.cpp", (call + ");", call + ", hintRoute, rootID);"))


def serialize_zerotier_frames(zerotier):
    trace_neighbor_hints(zerotier)
    # Keep probe identity inside the SDK. Recheck the selected path under
    # the peer lock before expiring it, leaving other paths in scope intact.
    edit(zerotier, "node/Peer.hpp", (
        "#include <list>", "#include <atomic>\n#include <list>",
    ), (
        "\t~Peer()\n",
        "\tstd::atomic<int64_t> flClashLastRx{0}; // negative for relayed packets\n"
        """    int64_t flClashProbeTime = 0;
    SharedPtr<Path> flClashProbePath;
    bool flClashVerified(const InetAddress& endpoint, int64_t now) {
        Mutex::Lock lock(_paths_m);
        for (unsigned i=0; i<ZT_MAX_PEER_NETWORK_PATHS && _paths[i].p; ++i)
            if (_paths[i].lr == now && _paths[i].p->address() == endpoint) return true;
        return false;
    }
    bool flClashCheckPath(const SharedPtr<Path>& path, int64_t since, int64_t now, bool stale)
    {
        Mutex::Lock lock(_paths_m);
        const bool match = stale && flClashProbeTime == since && flClashProbePath == path;
        flClashProbeTime = now;
        flClashProbePath = path;
        if (!match || now <= since || path->lastIn() >= since || _lastReceive >= since)
            return false;
        for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS && _paths[i].p; ++i) {
            if (_paths[i].p == path && _paths[i].lr < since) {
                _paths[i].lr = 0;
                return true;
            }
        }
        return false;
    }
""" + "\t~Peer()\n",
    ))
    edit(zerotier, "node/Peer.cpp", (
        "\t_lastReceive = now;\n",
        "\t_lastReceive = now;\n\tflClashLastRx.store(hops ? -now : now, std::memory_order_relaxed);\n",
    ))
    edit(zerotier, "node/Switch.cpp", (
        "// call on separate background thread\n"
        "\t\t\t\t\t// this prevents problems related to trying to do rx while inside of doing tx, such as acquiring same lock recursively",
        "// Android queues the frame without reentering ZeroTier. Its outer event loop drains the queue after TX returns.",
    ), *(
        (f"std::thread([=]() {{ {call} }}).detach();", call)
        for call in (
            "RR->node->putFrame(tPtr, network->id(), network->userPtr(), peerMac, from, ZT_ETHERTYPE_IPV6, 0, adv, 72);",
            "RR->node->putFrame(tPtr, network->id(), network->userPtr(), from, to, etherType, vlanId, data, len);",
        )
    ))


def add_lan_diagnostics(app, zerotier):
    source = HERE / "diagnostics"
    for name in ("LanDiagnostics.cpp", "LanDiagnostics.hpp"):
        shutil.copyfile(source / name, zerotier / "node" / name)
    shutil.copyfile(source / "LanDiagnostics.hpp", app / "core/ztbridge/include/LanDiagnostics.hpp")
    edit(zerotier, "node/Peer.cpp", (
        '#include "Peer.hpp"', '#include "Peer.hpp"\n#include "LanDiagnostics.hpp"',
    ), (
        "\t\t\t\twhile (p != pathsToPush.end()) {\n",
        "\t\t\t\twhile (p != pathsToPush.end()) {\n\t\t\t\t\tconst auto firstCandidate = p;\n",
    ), (
        "\t\t\t\t\t\tMetrics::pkt_push_direct_paths_out++;\n"
        "\t\t\t\t\t\tconst bool wireOK = path->send(RR, tPtr, outp->data(), outp->size(), now);",
        "\t\t\t\t\t\tMetrics::pkt_push_direct_paths_out++;\n"
        "\t\t\t\t\t\tconst bool wireOK = path->send(RR, tPtr, outp->data(), outp->size(), now);\n"
        "\t\t\t\t\t\tconst auto packetId = static_cast<unsigned long long>(outp->packetId());\n"
        "\t\t\t\t\t\tchar via[64];\n"
        '\t\t\t\t\t\tzt_log_lan_diagnostics("announce peer=%010llx packet=%016llx sent=%d via=%s count=%u",\n'
        "\t\t\t\t\t\t\tstatic_cast<unsigned long long>(_id.address().toInt()), packetId, wireOK,\n"
        "\t\t\t\t\t\t\tpath->address().toString(via), count);\n"
        "\t\t\t\t\t\tfor (auto candidate = firstCandidate; candidate != p; ++candidate) {\n"
        "\t\t\t\t\t\t\tif (candidate->ss_family != AF_INET && candidate->ss_family != AF_INET6) continue;\n"
        "\t\t\t\t\t\t\tchar endpoint[64];\n"
        '\t\t\t\t\t\t\tzt_log_lan_diagnostics("candidate packet=%016llx endpoint=%s", packetId, candidate->toString(endpoint));\n'
        "\t\t\t\t\t\t}",
    ))
    edit(app, "core/ztbridge/bridge.cpp", (
        '#include "ZeroTierOne.h"', '#include "ZeroTierOne.h"\n#include "LanDiagnostics.hpp"',
    ), (
        "    if (fd < 0 || getsockname(fd, reinterpret_cast<sockaddr *>(&endpoint), &length) != 0) return 0;",
        '    char candidate[INET6_ADDRSTRLEN] = "?";\n'
        "    inet_ntop(family == 4 ? AF_INET : AF_INET6, address, candidate, sizeof(candidate));\n"
        "    if (fd < 0 || getsockname(fd, reinterpret_cast<sockaddr *>(&endpoint), &length) != 0) {\n"
        '        zt_log_lan_diagnostics("register address=%s/%u result=no_socket", candidate, prefix_bits);\n'
        "        return 0;\n    }",
    ), (
        "    if (!ZT_Node_addLocalInterfaceAddress(bridge->node, &endpoint)) return 0;",
        "    const unsigned int port = family == 4\n"
        "        ? ntohs(reinterpret_cast<const sockaddr_in *>(&endpoint)->sin_port)\n"
        "        : ntohs(reinterpret_cast<const sockaddr_in6 *>(&endpoint)->sin6_port);\n"
        "    const int registered = ZT_Node_addLocalInterfaceAddress(bridge->node, &endpoint);\n"
        '    zt_log_lan_diagnostics("register address=%s/%u port=%u registered=%d", candidate, prefix_bits, port, registered);\n'
        "    if (!registered) return 0;",
    ))
    edit(app, "core/ztbridge/node.go", (
        '#include "bridge.h"', '#include "bridge.h"\n#include "include/LanDiagnostics.hpp"',
    ), (
        "func protectUDP(",
        "func ConfigureLanDiagnostics(path string) {\n"
        "\tname := C.CString(path)\n\tdefer C.free(unsafe.Pointer(name))\n\tC.zt_configure_lan_diagnostics(name)\n}\n\n"
        "func logLanUnderlay(handle uint64, addresses string) {\n"
        "\ttext := C.CString(addresses)\n\tdefer C.free(unsafe.Pointer(text))\n"
        "\tC.zt_log_lan_underlay(C.ulonglong(handle), text)\n}\n\nfunc protectUDP(",
    ))
    edit(app, "core/ztbridge/split.go", ("\ts.underlay.Store(network)\n",
        "\ts.underlay.Store(network)\n\tlogLanUnderlay(handle, addresses)\n"))
    edit(app, "core/tun/combined.go", (
        '\t\tProxyAccessControl bool            `json:"proxyAccessControl"`',
        '\t\tProxyAccessControl bool            `json:"proxyAccessControl"`\n'
        '\t\tLanDiagnosticsPath string          `json:"lanDiagnosticsPath"`',
    ), (
        "\tnetworks, err := ztbridge.ParseNetworks(string(settings.Networks))",
        "\tztbridge.ConfigureLanDiagnostics(settings.LanDiagnosticsPath)\n"
        "\tnetworks, err := ztbridge.ParseNetworks(string(settings.Networks))",
    ))
    edit(app, VPN_KOTLIN, (
        "        val combinedSettings = JSONObject()",
        '        val lanDiagnosticsPath = runCatching {\n'
        '            getExternalFilesDir("zt-diagnostics")?.resolve("zerotier-lan.log")?.absolutePath\n'
        "        }.getOrNull()\n"
        "        val combinedSettings = JSONObject()\n"
        '            .put("lanDiagnosticsPath", lanDiagnosticsPath)',
    ))


def vpn_continuity(root):
    edit(root, "core/lib.go", ("func UpdateZeroTierNetwork(", """func ReportServiceGap(generation, awake, sleep int64) {
    defer recoverExport("reportServiceGap")
    tunLock.Lock()
    defer tunLock.Unlock()
    if tunHandler != nil && tunHandler.generation == generation && tunHandler.apps != nil {
        tunHandler.apps.ServiceGap(awake, sleep)
    }
}

func UpdateZeroTierNetwork("""))
    edit(root, "core/mobile/mobile.go", ("func UpdateZeroTierNetwork(", """func ReportServiceGap(generation, awake, sleep int64) {
    core.ReportServiceGap(generation, awake, sleep)
}

func UpdateZeroTierNetwork("""))
    edit(root, f"{CORE_KOTLIN}/Core.kt", ("    fun updateZeroTierNetwork(", """    fun reportServiceGap(generation: Long, awake: Long, sleep: Long) =
        Mobile.reportServiceGap(generation, awake, sleep)

    fun updateZeroTierNetwork("""))
    edit(root, NETWORK_KOTLIN, (
        "import android.os.Build", "import android.os.Build\nimport android.os.SystemClock",
    ), (
        "        this.generation = generation", """        this.generation = generation
        handler.removeCallbacks(pulse)
        lastUp = SystemClock.uptimeMillis()
        lastElapsed = SystemClock.elapsedRealtime()
        handler.postDelayed(pulse, 2000L)""",
    ), (
        "        if (this.generation == generation) this.generation = null", """        if (this.generation == generation) {
            this.generation = null
            handler.removeCallbacks(pulse)
        }
    }

    private var lastUp = 0L
    private var lastElapsed = 0L
    private val pulse = Runnable { checkContinuity() }

    @Synchronized
    private fun checkContinuity() {
        val token = generation ?: return
        val up = SystemClock.uptimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val awake = up - lastUp
        val sleep = (elapsed - lastElapsed - awake).coerceAtLeast(0L)
        lastUp = up
        lastElapsed = elapsed
        handler.removeCallbacks(pulse)
        handler.postDelayed(pulse, 2000L)
        if (awake < 6000L && sleep < 6000L) return
        Core.reportServiceGap(token, awake, sleep)
        // Callbacks own membership. Refresh only tracked links, on their handler.
        runCatching {
            val cm = connectivity ?: return
            if (Build.VERSION.SDK_INT >= 26) {
                for (network in networkInfos.keys) {
                    val caps = cm.getNetworkCapabilities(network) ?: continue
                    val props = cm.getLinkProperties(network) ?: continue
                    callback.onCapabilitiesChanged(network, caps)
                    callback.onLinkPropertiesChanged(network, props)
                }
            }
            updateDns()
        }.onFailure { GlobalState.log("VPN link recheck failed") }""",
    ), (
        "runCatching { requireNotNull(connectivity).registerNetworkCallback(request, callback) }",
        """runCatching {
            val cm = requireNotNull(connectivity)
            if (Build.VERSION.SDK_INT >= 26) cm.registerNetworkCallback(request, callback, handler)
            else cm.registerNetworkCallback(request, callback)
        }""",
    ))
    dns = "core/Clash.Meta/listener/sing_tun/dns.go"
    edit(root, dns, (
        "func relayDnsPacket(ctx", "func (h *ListenerHandler) relayDnsPacket(ctx",
    ), (
        "go relayDnsPacket(ctx, buffer", "go h.relayDnsPacket(ctx, buffer",
    ), (
        "go relayDnsPacket(ctx, readBuff", "go h.relayDnsPacket(ctx, readBuff",
    ), (
        "ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDnsRelayTimeout)",
        """started := time.Now()
    written := false
    if h.apps != nil {
        a := &h.apps.activity
        a.queries.Add(1)
        defer func() {
            if time.Since(started) >= time.Second { a.slow.Add(1) }
            if written { a.replies.Add(1) } else { a.failed.Add(1) }
        }()
    }
    ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDnsRelayTimeout)""",
    ), (
        "err = conn.WritePacket(writeBuff, dest) // WritePacket will release writeBuff",
        """// Preserve normal resolver timeout responses. Only discard work that
    // crossed both the relay deadline and the scheduling-gap threshold.
    if deadline, ok := ctx.Deadline(); ok && time.Since(started) >= 6*time.Second && !time.Now().Before(deadline) {
        writeBuff.Release()
        return
    }
    err = conn.WritePacket(writeBuff, dest)
    written = err == nil""",
    ))
    for method in ("NewConnection", "NewPacket", "NewPacketConnection"):
        anchor = f"func (h *ListenerHandler) {method}("
        header, = [line for line in (root / dns).read_text(encoding="utf-8").splitlines() if line.startswith(anchor)]
        edit(root, dns, (header, header + "\n\tif h.apps != nil { h.apps.activity.inbound.Add(1) }"))
    add_vpn_battery_settings(root)


def add_vpn_battery_settings(root):
    # The upstream on-demand plugin can report vendor policy instead of Doze.
    # Query the Android exemption separately and leave that workflow intact.
    edit(root, "android/app/src/main/kotlin/com/follow/clash/plugins/BatteryPlugin.kt", (
        "        when (call.method) {", """        when (call.method) {
            "vpnBatteryExempt" -> result.success(
                context.getSystemService(PowerManager::class.java)
                    ?.isIgnoringBatteryOptimizations(context.packageName)
            )
            "vpnBatterySettings" -> {
                val activity = activityBinding?.activity
                result.success(activity != null && optimizationPages().any { launch(activity, it) })
            }""",
    ))
    edit(root, "lib/plugins/battery.dart", (
        "  /// Completes once the user leaves the settings page; the answer itself", """  Future<bool?> vpnExempt() => _methodChannel.invokeMethod<bool>('vpnBatteryExempt');

  Future<bool?> openVpnSettings() => _methodChannel.invokeMethod<bool>('vpnBatterySettings');

  /// Completes once the user leaves the settings page; the answer itself""",
    ))
    edit(root, "lib/views/config/network.dart", (
        "import 'dart:io';", "import 'dart:io';\nimport 'package:fl_clash/plugins/battery.dart';\nimport 'package:fl_clash/ui/icons/icons.dart';",
    ), (
        "            DNSHijackingItem(),", "            DNSHijackingItem(),\n            VpnBatteryItem(),",
    ), (
        "class VpnSections extends ConsumerWidget {", """class VpnBatteryItem extends StatefulWidget {
  const VpnBatteryItem({super.key});

  @override
  State<VpnBatteryItem> createState() => _VpnBatteryItemState();
}

class _VpnBatteryItemState extends State<VpnBatteryItem> {
  late final AppLifecycleListener _listener;
  bool? exempt;
  bool failed = false;
  bool opening = false;
  int revision = 0;

  @override
  void initState() {
    super.initState();
    _listener = AppLifecycleListener(onResume: refresh);
    refresh();
  }

  @override
  void dispose() {
    _listener.dispose();
    super.dispose();
  }

  Future<void> refresh() async {
    final request = ++revision;
    bool? value;
    try {
      value = await BatteryOptimization.instance.vpnExempt();
    } catch (_) {
      value = null;
    }
    if (mounted && request == revision) setState(() {
      exempt = value;
      failed = value == null;
    });
  }

  Future<void> open() async {
    if (opening || exempt == true) return;
    opening = true;
    try {
      final ok = await BatteryOptimization.instance.openVpnSettings();
      if (mounted && ok != true) setState(() => failed = true);
    } catch (_) {
      if (mounted) setState(() => failed = true);
    } finally {
      opening = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final zh = Localizations.localeOf(context).languageCode == 'zh';
    final hint = failed
        ? (zh ? '请在系统应用设置中检查电池和后台限制' : 'Check battery and background limits in app settings')
        : exempt == true
        ? (zh ? '已豁免。若仍断网，请检查后台运行限制' : 'Exempt. Check background limits if VPN stalls.')
        : exempt == false
        ? (zh ? '未豁免。允许后台运行有助于保持 VPN 连接' : 'Not exempt. Allow background use.')
        : (zh ? '正在检查…' : 'Checking…');
    return ListItem(
      title: Text(context.appLocalizations.ignoreBatteryOptimization),
      subtitle: Text(hint),
      trailing: exempt == true ? null : const GlyphIcon(AppGlyphs.chevronForward),
      onTap: exempt == true ? null : open,
    );
  }
}

class VpnSections extends ConsumerWidget {""",
    ))


def apply_patches(app, zt, *, networks, lan_diagnostics, application_id):
    """Apply the same ordered transformations in builds and compatibility probes."""
    serialize_zerotier_frames(zt)
    bridge = app / "core/ztbridge"
    shutil.copytree(HERE / "overlay", bridge)
    (bridge / "include").mkdir()
    (bridge / "lib").mkdir()
    shutil.copyfile(zt / "include/ZeroTierOne.h", bridge / "include/ZeroTierOne.h")
    add_network_profiles(app, networks)
    route_tun(app)
    install_fakeip_leases(app)
    proxy_access_control(app)
    vpn_continuity(app)
    if lan_diagnostics:
        add_lan_diagnostics(app, zt)
    apply_quick_launch(app)
    configure_app(app, application_id)


def stage_notices(app):
    folder = app / "android/app/src/main/assets/flclashzt-licenses"
    folder.mkdir(parents=True, exist_ok=False)
    for source in NOTICES:
        shutil.copyfile(source, folder / source.name)


def prepare(args):
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    app, zt = output / "flclash", output / "zerotier"
    checkout(app, args.flclash_source, FLCLASH)
    android_only(app)
    checkout(zt, args.zerotier_source, ZEROTIER)
    tree_line = run(["git", "ls-tree", "HEAD", "core/Clash.Meta"], cwd=app, capture=True)
    if tree_line.split()[:3] != ["160000", "commit", MIHOMO]:
        raise ValueError("FlClash's Mihomo gitlink does not match the integration")
    checkout(app / "core/Clash.Meta", args.mihomo_source, MIHOMO)
    prism = run(["git", "ls-tree", "HEAD", "plugins/prism_ui"], cwd=app, capture=True)
    if prism.split()[:3] != ["160000", "commit", PRISM]:
        raise ValueError("FlClash's Prism UI gitlink does not match the integration")
    checkout(app / "plugins/prism_ui", args.prism_source, PRISM)
    apply_patches(app, zt, networks=args.networks, lan_diagnostics=args.lan_diagnostics,
                  application_id=args.application_id)
    stage_notices(app)
    (output / "sources.json").write_text(json.dumps({
        "notices": {path.name: sha256(path) for path in NOTICES},
        "flclash": FLCLASH, "mihomo": MIHOMO, "prism": PRISM, "zerotier": ZEROTIER,
        "application_id": args.application_id,
        "application_name": APP_NAME, "app_environment": APP_ENV,
        "abi": "arm64-v8a", "lan_diagnostics": args.lan_diagnostics, "integration_sources": {
            path.relative_to(HERE).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [Path(__file__).resolve(), HERE / "start_combined.go", HERE / "CMakeLists.txt", HERE / "lan_probe.cpp",
                         HERE / "ZeroTierNetworks.kt", *(HERE / name for name in PROFILE_FILES), HERE / "ProxyAccessControl.kt",
                         HERE / "QuickLaunch.kt", HERE / "TunRoutes.kt", HERE / "app_router.go", HERE / "physical_android.go",
                         HERE / "udp_owner.go", HERE / "tcp_dial.go",
                         HERE / "direct_dns.go", HERE / "direct_health.go", HERE / "fakeip_leases.go",
                         *sorted((HERE / "overlay").iterdir()),
                         *(sorted((HERE / "diagnostics").iterdir()) if args.lan_diagnostics else [])]
            if path.is_file()
        },
    }, indent=2) + "\n", encoding="utf-8")
    return app, zt


def sdk_paths():
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        raise ValueError("Set ANDROID_HOME to the SDK with platforms 34–36, NDK r28c and CMake 3.22.1")
    sdk = Path(sdk).expanduser().resolve()
    ndk = sdk / "ndk" / NDK_VERSION
    cmake_bin = sdk / "cmake/3.22.1/bin"
    exe = ".exe" if os.name == "nt" else ""
    cmake = cmake_bin / f"cmake{exe}"
    ninja = cmake_bin / f"ninja{exe}"
    toolchain = ndk / "build/cmake/android.toolchain.cmake"
    prebuilt = list((ndk / "toolchains/llvm/prebuilt").glob(f"*/bin/clang{exe}"))
    platforms = [sdk / f"platforms/android-{api}/android.jar" for api in (34, 35, 36)]
    if not all(path.is_file() for path in (cmake, ninja, toolchain, *platforms)) or len(prebuilt) != 1:
        raise ValueError("Incomplete SDK: expected platforms 34–36, NDK r28c and CMake 3.22.1 (with Ninja)")
    return sdk, ndk, cmake, ninja, prebuilt[0]


def executable(name):
    command = shutil.which(name)
    if not command:
        raise ValueError(f"Missing {name} on PATH")
    return command


def apk_identity(aapt, path, *, expected_name=None):
    info = run([aapt, "dump", "badging", path], capture=True)
    match = re.search(r"^package: name='([^']+)' versionCode='(\d+)'", info, re.MULTILINE)
    if not match:
        raise ValueError(f"Could not read application ID/version code in {path}")
    if expected_name is not None:
        label = re.search(r"^application-label:'([^']+)'", info, re.MULTILINE)
        if label is None or label.group(1) != expected_name:
            raise ValueError(f"Generated APK application label differs from {expected_name}")
    return match.group(1), int(match.group(2))


def check_apk_notices(apk):
    for source in NOTICES:
        name = "assets/flclashzt-licenses/" + source.name
        if name not in apk.namelist() or apk.read(name) != source.read_bytes():
            raise ValueError(f"Missing or altered APK notice: {name}")
    for font, expected in FONT_HASHES.items():
        name = "assets/flutter_assets/assets/fonts/" + font
        if name not in apk.namelist() or hashlib.sha256(apk.read(name)).hexdigest() != expected:
            raise ValueError(f"Review the changed font and its attribution: {font}")


def check_apk_payload(path):
    with zipfile.ZipFile(path) as apk:
        check_apk_notices(apk)
        libraries = {name for name in apk.namelist() if name.startswith("lib/") and name.endswith(".so")}
        required = {"lib/arm64-v8a/libclash.so", "lib/arm64-v8a/librust_api.so"}
        if not required <= libraries or any(not name.startswith("lib/arm64-v8a/") for name in libraries):
            raise ValueError("The generated APK does not contain the Go and Rust libraries for arm64 only")
        clang = sdk_paths()[-1]
        readelf = clang.with_name("llvm-readelf" + clang.suffix)
        with tempfile.TemporaryDirectory() as folder:
            core = apk.extract("lib/arm64-v8a/libclash.so", folder)
            dynamic = run([readelf, "-d", core], capture=True)
        if re.search(r"\(NEEDED\).*\[libc\+\+_shared\.so\]", dynamic) and (
            "lib/arm64-v8a/libc++_shared.so" not in libraries
        ):
            raise ValueError("libclash.so requires missing libc++_shared.so")


def build_core(args, app, zerotier, ndk, cmake, ninja, clang, go):
    core_build = args.output / "zt-build"
    run([
        cmake, "-S", HERE, "-B", core_build, "-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={ninja.as_posix()}",
        f"-DCMAKE_TOOLCHAIN_FILE={(ndk / 'build/cmake/android.toolchain.cmake').as_posix()}",
        "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-23", "-DCMAKE_BUILD_TYPE=Release",
        f"-DZEROTIER_SOURCE={zerotier.as_posix()}",
    ])
    run([cmake, "--build", core_build, "--parallel", args.jobs])
    shutil.copyfile(core_build / "libzerotiercore.a", app / "core/ztbridge/lib/libzerotiercore.a")

    # Android's :core Gradle task binds ./mobile with gomobile and packages
    # libclash.so. CGO links this archive through the ztbridge package.


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cleanup_intermediates(output, apk):
    """Prune known release staging files, never whole Gradle or Flutter trees."""
    app = output / "flclash"
    build_dir = app / "build"
    removed = total = 0

    def linked(info):
        return stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )

    def files(folder):
        # Python 3.11's is_symlink() alone does not cover Windows junctions.
        current = output
        try:
            for part in (".", *folder.relative_to(output).parts):
                current /= part
                info = current.lstat()
                if linked(info) or not stat.S_ISDIR(info.st_mode):
                    return
        except FileNotFoundError:
            return
        if os.path.lexists(folder / ".git"):
            return
        for path in folder.iterdir():
            info = path.lstat()
            if linked(info):
                continue
            if stat.S_ISDIR(info.st_mode):
                yield from files(path)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                yield path, info

    # Preserve every distinct native binary, including unstripped and other
    # ABI variants that are absent from the split APK.
    retained = set()
    assets = {}
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if name.startswith("assets/flutter_assets/"):
                with archive.open(name) as asset:
                    assets[name] = hashlib.file_digest(asset, "sha256").hexdigest()
            elif name.startswith("lib/") and name.endswith(".so"):
                with archive.open(name) as lib:
                    retained.add(hashlib.file_digest(lib, "sha256").hexdigest())
    for folder in (app / CORE_JNI / "jniLibs", app / ".dart_tool/flutter_build",
                   build_dir / "core/intermediates/cxx", build_dir / "jni/intermediates/cxx"):
        for path, _ in files(folder):
            if path.suffix == ".so":
                retained.add(sha256(path))

    stages = {
        "merged_native_libs": {".so"}, "merged_jni_libs": {".so"},
        "library_jni": {".so"}, "library_and_local_jars_jni": {".so"},
        "stripped_native_libs": {".so"}, "local_aar_for_lint": {".aar"},
        "compressed_assets": {".jar"}, "dex": {".dex"},
        "merged_res": {".flat"}, "verified_library_resources": {".flat"},
        "flutter": {".so"}, "assets": set(),
    }
    for module in ("app", "core"):
        for stage, suffixes in stages.items():
            folder = build_dir / module / "intermediates" / stage / "release"
            for path, info in files(folder):
                try:
                    parts = path.relative_to(folder).parts
                    if stage in ("assets", "flutter") and "flutter_assets" in parts:
                        key = "/".join(("assets", *parts[parts.index("flutter_assets"):]))
                        if path.suffix not in {".dat", ".mmdb", ".metadb", ".ttf", ".otf", ".png", ".svg"}:
                            continue
                        if assets.get(key) != sha256(path):
                            continue
                    elif path.suffix not in suffixes:
                        continue
                    elif path.suffix == ".so":
                        digest = sha256(path)
                        if digest not in retained:
                            retained.add(digest)
                            continue
                    path.unlink()
                    removed += 1
                    total += info.st_size
                except OSError as error:
                    print(f"Cleanup skipped {path}: {error}", file=sys.stderr)
    print(f"Removed {removed} staging files ({total / 2**20:.1f} MiB logical size)")


def package_apk(args, app, sdk, flutter, aapt, apksigner):
    fresh = app == args.output / "flclash" and not os.path.lexists(app / "build")
    env = os.environ.copy()
    env["ANDROID_HOME"] = str(sdk)
    run([flutter, "pub", "get", "--enforce-lockfile"], cwd=app, env=env)
    command = [flutter, "build", "apk", "--release", "--no-pub", "--target-platform=android-arm64",
               "--split-per-abi", f"--dart-define=APP_ENV={APP_ENV}"]
    if args.version_code:
        # Flutter adds 1000 times its arm64 ABI index (2) to split APKs.
        command.append(f"--build-number={args.version_code - FLUTTER_ARM64_VERSION_OFFSET}")
    run(command, cwd=app, env=env)
    candidate = app / "build/app/outputs/flutter-apk/app-arm64-v8a-release.apk"
    digest = sha256(candidate)
    check_apk_payload(candidate)
    package, version = apk_identity(aapt, candidate, expected_name=APP_NAME)
    if package != (args.application_id) or (args.version_code and version != args.version_code):
        raise ValueError("Generated APK package or version code differs from the build request")
    run(["java", "-jar", apksigner, "verify", candidate])
    final = args.output / "FlClashZT-arm64.apk"
    temporary = final.with_suffix(".apk.tmp")
    shutil.copyfile(candidate, temporary)
    temporary.replace(final)
    if sha256(final) != digest:
        raise ValueError("Final APK differs from the verified build output")
    print(f"APK: {final}")
    print(f"SHA-256: {digest}")
    if args.keep_intermediates:
        return
    if not fresh:
        print("Skipping cleanup of a pre-existing or external Flutter build tree.")
    else:
        try:
            cleanup_intermediates(args.output, final)
        except (OSError, zipfile.BadZipFile) as error:
            print(f"Verified APK retained. Cleanup incomplete: {error}", file=sys.stderr)


def build(args, app, zerotier):
    sdk, ndk, cmake, ninja, clang = sdk_paths()
    flutter = executable("flutter")
    go = executable("go")
    build_tools = sdk / "build-tools/36.0.0"
    aapt = build_tools / ("aapt.exe" if os.name == "nt" else "aapt")
    apksigner = build_tools / "lib/apksigner.jar"
    if not aapt.is_file() or not apksigner.is_file():
        raise ValueError("Install Android SDK Build-Tools 36.0.0")
    build_core(args, app, zerotier, ndk, cmake, ninja, clang, go)
    package_apk(args, app, sdk, flutter, aapt, apksigner)


def parse_networks(args):
    if args.network and (args.network_id or args.private_route):
        raise ValueError("Use either --network or --network-id with --private-route")
    if args.network:
        entries = [(network, cidrs.split(",") if separator else [])
                   for network, separator, cidrs in (entry.partition("=") for entry in args.network)]
    elif args.network_id:
        entries = [(args.network_id, args.private_route or [])]
    elif args.private_route:
        raise ValueError("--private-route requires --network-id")
    else:
        entries = []
    internal = (ipaddress.ip_network("172.19.0.0/30"), ipaddress.ip_network("fdfe:dcba:9876::/126"))
    networks = {}
    owners = {}
    for network, cidrs in entries:
        if not re.fullmatch(r"[0-9a-fA-F]{16}", network) or int(network, 16) == 0:
            raise ValueError("Network ID must be a nonzero 16-digit hexadecimal ID")
        network = network.lower()
        routes = networks.setdefault(network, {})
        for cidr in cidrs:
            if "%" in cidr:
                raise ValueError("A private IPv6 CIDR cannot contain an interface zone")
            prefix = ipaddress.ip_network(cidr)
            if prefix.network_address.is_loopback:
                raise ValueError(f"Private CIDR {prefix} is a loopback route")
            if any(prefix.overlaps(address) for address in internal):
                raise ValueError(f"Private CIDR {prefix} overlaps a FlClash TUN/DNS subnet")
            owner = owners.setdefault(prefix, network)
            if owner != network:
                raise ValueError(f"Private CIDR {prefix} is assigned to two ZeroTier networks")
            routes[prefix] = None
    return networks


def args_from(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "build/preview")
    parser.add_argument("--network", action="append", metavar="ID[=PREFIX[,PREFIX]]", help="ZeroTier network with optional bootstrap routes; repeat as needed")
    parser.add_argument("--network-id", help="Single ZeroTier network ID (16 hexadecimal digits)")
    parser.add_argument("--private-route", action="append", help="IPv4 or IPv6 CIDR owned by --network-id; repeat as needed")
    for component, url in UPSTREAMS.items():
        parser.add_argument(f"--{component}-source", default=url)
    parser.add_argument("--prepare-only", action="store_true", help="Generate source code and exit before any compilation")
    parser.add_argument("--keep-intermediates", action="store_true", help="Keep release staging files after APK verification")
    parser.add_argument("--lan-diagnostics", action="store_true", help="Log ZeroTier LAN registration and advertisements")
    parser.add_argument("--release-candidate", action="store_true", help="Use the release package ID for subsequent offline signing")
    parser.add_argument("--version-code", type=int, help="Final Android APK version code, including Flutter's arm64 offset")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 4), help="Parallel jobs for ZeroTier core compilation")
    args = parser.parse_args(argv)
    try:
        args.networks = parse_networks(args)
    except ValueError as error:
        parser.error(str(error))
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.version_code is not None and not FLUTTER_ARM64_VERSION_OFFSET < args.version_code <= 2_100_000_000:
        parser.error("--version-code must be between 2001 and 2100000000 for arm64 split APKs")
    args.output = args.output.resolve()
    if args.release_candidate and (not args.version_code or args.networks or args.lan_diagnostics):
        parser.error("Release candidates require --version-code and prohibit network seeds and LAN diagnostics")
    args.application_id = APP_ID if args.release_candidate else APP_ID + ".preview"
    return args


def main(argv):
    args = args_from(argv)
    try:
        app, zerotier = prepare(args)
        print(f"Generated sources: {args.output}", flush=True)
        if not args.prepare_only:
            build(args, app, zerotier)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(f"Build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
