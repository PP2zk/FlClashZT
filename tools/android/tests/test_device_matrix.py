import contextlib
import io
import ipaddress
import json
import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import device_matrix as matrix

APP = "org.flclashzt.app"
IP = ipaddress.ip_address("192.0.2.60")
URL = "https://example.org/check"
STATE = """Active default network: 108
NetworkAgentInfo{network{108} handle{999} ni{WIFI CONNECTED extra: null}
NetworkAgentInfo{network{111} handle{998} ni{VPN CONNECTED extra: VPN:org.flclashzt.app}
"""


def fake_run(*, emulator=False, package=APP, states=(STATE, STATE), route="tun0",
             http="204 192.0.2.2", banner="SSH-2.0-Test", missing=""):
    snapshots = iter(states)

    def run(command):
        if command.startswith("getprop"):
            return ("1\n1\n36\nx86_64\n" if emulator else "\n\n36\narm64-v8a\n")
        if command.startswith("pm list"):
            return "package:" + package + "\n" if package else ""
        if command.startswith("for t in"):
            return missing
        if command.startswith("dumpsys"):
            return next(snapshots)
        if "route get" in command:
            return f"{IP} dev {route} table 123 src 192.0.2.2"
        if command.startswith("timeout"):
            if route == "wlan0":
                raise AssertionError("SSH sent on a non-VPN route")
            return banner
        if command.startswith("curl"):
            return http
        if command.startswith("ip -o"):
            return "12: tun0    inet 192.0.2.2/30 scope global tun0"
        raise AssertionError(command)
    return run


class DeviceTests(unittest.TestCase):
    def sample(self, **kwargs):
        return matrix.sample(fake_run(**kwargs), APP, IP, 22, URL)

    def test_probes_independent(self):
        self.assertEqual(self.sample(), dict(status="pass", ssh="ok", https="ok", underlay="wifi"))
        self.assertEqual(self.sample(route="wlan0")["ssh"], "no_tun")
        self.assertEqual(self.sample(banner="HTTP/1.1 200 OK")["ssh"], "no_banner")
        self.assertEqual(self.sample(http="204 192.0.2.20")["https"], "tun_unverified")
        self.assertEqual(self.sample(http="200 192.0.2.2")["https"], "unexpected_status")
        self.assertEqual(self.sample(http="204 192.0.2.2FAILED")["https"], "request_failed")

    def test_vpn_and_transition(self):
        for state, reason in [(STATE.replace(APP, APP + ".preview"), "other_vpn"),
                              ("Active default network: 108", "vpn_down"),
                              ("permission denied", "vpn_owner_unknown"), (STATE * 2, "multiple_vpns")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(matrix.Unavailable, reason):
                self.sample(states=[state])
        mobile = STATE.replace("WIFI", "MOBILE")
        self.assertEqual(self.sample(states=[STATE, mobile])["status"], "transition")
        self.assertEqual(self.sample(states=[mobile, mobile])["underlay"], "mobile")
        nr = STATE.replace("WIFI", "MOBILE[NR]")
        self.assertEqual(self.sample(states=[nr, nr])["underlay"], "mobile")
        self.assertEqual(self.sample(states=[nr, STATE])["status"], "transition")
        unknown = STATE.replace("WIFI", "MOBILE_OTHER")
        self.assertEqual(self.sample(states=[unknown, unknown])["underlay"], "unknown")
        self.assertEqual(self.sample(states=[STATE, STATE.replace("111", "112")])["status"], "transition")

    def test_device_and_preview(self):
        run = fake_run(emulator=True, package=APP + ".preview")
        self.assertEqual(matrix.identify(run, APP),
                         dict(emulator=True, api=36, arm64=False, status="not_installed"))
        self.assertNotIn("status", matrix.identify(run, APP + ".preview"))
        self.assertEqual(matrix.identify(fake_run(missing="curl"), APP)["status"], "probe_tools_missing")

    def test_multiple_devices_and_private_output(self):
        def shell(adb, serial, command):
            if serial == "device-B":
                raise matrix.Unavailable("adb_unavailable")
            return fake_run()(command)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(matrix, "shell", shell):
            code = matrix.main(["--serial", "device-A", "--serial", "device-B",
                                "--ssh-ip", str(IP), "--https-url", URL])
        self.assertEqual(code, 1)
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual({r["device"]: r["status"] for r in rows}, {1: "pass", 2: "adb_unavailable"})
        for private in ["device-A", "device-B", "192.0.2.", URL, "SSH-2.0"]:
            self.assertNotIn(private, out.getvalue())

    def test_unscoped_targets_only(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            matrix.main(["--serial", "example", "--ssh-ip", "fe80::1%bad",
                         "--https-url", URL])


if __name__ == "__main__":
    unittest.main()
