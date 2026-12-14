"""Read-only Android VPN smoke checks. See DEVICE_TESTS.md for scope."""

import argparse
import concurrent.futures
import ipaddress
import json
import math
import re
import shlex
import subprocess
import threading
import time
import urllib.parse


OUTPUT_LOCK = threading.Lock()


class Unavailable(Exception):
    pass


def shell(adb, serial, command):
    try:
        result = subprocess.run([adb, "-s", serial, "shell", command],
                                capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        raise Unavailable("adb_unavailable") from None
    if result.returncode:
        reason = "adb_unavailable" if b"adb:" in result.stderr else "command_failed"
        raise Unavailable(reason)
    return result.stdout.decode("utf-8", errors="replace")


def identify(run, package):
    props = run("getprop ro.kernel.qemu; getprop ro.boot.qemu; "
                "getprop ro.build.version.sdk; getprop ro.product.cpu.abi").splitlines()
    if len(props) != 4 or not props[2].isdigit():
        raise Unavailable("device_unknown")
    api, abi = props[2:]
    device = dict(api=int(api), arm64=abi.strip() == "arm64-v8a",
                  emulator=any(v.strip() == "1" for v in props[:2]))
    packages = run("pm list packages org.flclashzt.app").splitlines()
    if "package:" + package not in packages:
        return dict(device, status="not_installed")
    tools = run("for t in nc timeout curl ip; do command -v $t >/dev/null || echo $t; done; true")
    if tools.strip():
        return dict(device, status="probe_tools_missing")
    return device


def state(run, package):
    # Keep Android's raw connectivity metadata out of the report.
    data = run("dumpsys connectivity | grep -E 'Active default network:|ni[{]' | cut -c1-240")
    default = re.search(r"Active default network:\s*(\d+)", data)
    transport = "unknown"
    if default:
        # Android can include the radio subtype, e.g. MOBILE[NR] or MOBILE[LTE].
        match = re.search(r"network\{" + default[1] +
                          r"\}.*?ni\{(WIFI|MOBILE|ETHERNET)(?:\[[^\]\r\n]*\])? ", data)
        if match:
            transport = match[1].lower()
    vpns = re.findall(r"network\{(\d+)\}.*?ni\{VPN CONNECTED extra: VPN:([\w.]+)", data)
    if not vpns:
        raise Unavailable("vpn_owner_unknown" if "VPN CONNECTED" in data or not default else "vpn_down")
    if len(vpns) != 1:
        raise Unavailable("multiple_vpns")
    if vpns[0][1] != package:
        raise Unavailable("other_vpn")
    return vpns[0][0], transport


def ssh(run, ip, port):
    family = "-" + str(ip.version)
    route = run(f"ip {family} route get {ip}")
    tun = re.search(r"\bdev (tun\d+)\b", route)
    if not tun:
        return None, "no_tun"
    # The probe reads only the server greeting and sends no credentials.
    banner = run(f"timeout 4 nc {family} -w 3 {ip} {port} </dev/null | head -c 512")
    return tun[1], "ok" if re.search(r"(?m)^SSH-2\.0-\S+", banner) else "no_banner"


def web(run, url):
    reply = run("curl -q -4 --noproxy '*' -s -o /dev/null --max-time 5 "
                "-w '%{http_code} %{local_ip}' " + shlex.quote(url) + " || echo FAILED")
    values = reply.split()
    if len(values) != 2 or "FAILED" in reply:
        return "request_failed", None
    if values[0] != "204":
        return "unexpected_status", None
    return "ok", values[1]


def sample(run, package, ip, port, url):
    vpn, transport = state(run, package)
    # Measure independently so a slow TCP handshake cannot mask an HTTPS result.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        request = pool.submit(web, run, url)
        tun, banner = ssh(run, ip, port)
        http, local_ip = request.result()
    if http == "ok":
        addresses = run("ip -o -4 addr show")
        interfaces = re.findall(r"(?m)^\d+: (tun\d+)\s+inet " + re.escape(local_ip) + "/", addresses)
        if len(interfaces) != 1 or (tun and tun != interfaces[0]):
            http = "tun_unverified"
    after = state(run, package)
    status = "pass" if banner == http == "ok" else "failed"
    if (vpn, transport) != after:
        status = "transition"
    return dict(underlay=transport, ssh=banner, https=http, status=status)


def check(args, serial, index):
    package = "org.flclashzt.app" + (".preview" if args.preview else "")
    start = time.monotonic()
    device = {}

    def run(command):
        return shell(args.adb, serial, command)

    for number in range(1, args.samples + 1):
        begin = time.monotonic()
        try:
            if not device:
                device = identify(run, package)
            result = {} if "status" in device else sample(run, package, args.ssh_ip, args.port, args.https_url)
        except Unavailable as exc:
            result = dict(status=str(exc))
        row = dict(device=index, sample=number, start_s=round(begin - start, 3),
                   end_s=round(time.monotonic() - start, 3), **device, **result)
        with OUTPUT_LOCK:
            print(json.dumps(row), flush=True)
        if "status" in device:
            break
        if number < args.samples:
            time.sleep(max(0, args.interval - (time.monotonic() - begin)))
    return row["status"] == "pass"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", action="append", required=True, help="Repeat for each device")
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--ssh-ip", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--https-url", required=True, help="Public HTTPS endpoint returning 204")
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--interval", type=float, default=1, help="Minimum seconds between sample starts")
    args = parser.parse_args(argv)
    try:
        args.ssh_ip = ipaddress.ip_address(args.ssh_ip)
        url = urllib.parse.urlsplit(args.https_url)
        if "%" in str(args.ssh_ip) or url.scheme != "https" or not url.hostname or url.username is not None:
            raise ValueError
    except ValueError:
        parser.error("Supply an unscoped SSH IP and an HTTPS URL without credentials")
    if not 1 <= args.port <= 65535 or args.samples < 1 or not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("Invalid port, sample count or interval")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(check, args, serial, i) for i, serial in enumerate(dict.fromkeys(args.serial), 1)]
        return 0 if all(job.result() for job in jobs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
