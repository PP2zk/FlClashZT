import contextlib
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_combined import args_from, configure_backup
import build_combined as build
from sign_release import check_defaults


class IdentityTests(unittest.TestCase):
    def test_packaged_notices_and_font_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp)
            build.stage_notices(app)
            assets = app / "android/app/src/main/assets"
            folder = assets / "flclashzt-licenses"
            self.assertIn("TwemojiCOLRv0.ttf", (folder / "FlClashZT-assets.txt").read_text())
            self.assertIn("SIL OPEN FONT LICENSE", (folder / "JetBrainsMono-OFL.txt").read_text())
            fonts = {"example.ttf": hashlib.sha256(b"original").hexdigest()}
            for fault in ("none", "missing", "altered", "font"):
                with self.subTest(fault=fault), patch.object(build, "FONT_HASHES", fonts):
                    with zipfile.ZipFile(io.BytesIO(), "w") as apk:
                        for path in folder.iterdir():
                            ofl = path.name == "JetBrainsMono-OFL.txt"
                            if ofl and fault == "missing":
                                continue
                            apk.writestr("assets/flclashzt-licenses/" + path.name,
                                         b"" if ofl and fault == "altered" else path.read_bytes())
                        apk.writestr("assets/flutter_assets/assets/fonts/example.ttf",
                                     b"changed" if fault == "font" else b"original")
                        if fault == "none":
                            build.check_apk_notices(apk)
                        else:
                            with self.assertRaisesRegex(ValueError, "example.ttf" if fault == "font" else "OFL"):
                                build.check_apk_notices(apk)

    def test_backup_exclusions_cover_legacy_cloud_and_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            main = root / "android/app/src/main"
            main.mkdir(parents=True)
            manifest = main / "AndroidManifest.xml"
            ns = "http://schemas.android.com/apk/res/android"
            manifest.write_text(f'<manifest xmlns:android="{ns}">\n    <application\n'
                                '        android:name=".App" />\n</manifest>', encoding="utf-8")
            configure_backup(root)
            app = ET.parse(manifest).find("application")
            self.assertEqual(app.get(f"{{{ns}}}name"), ".App")

            def resource(attr):
                ref = app.get(f"{{{ns}}}{attr}")
                self.assertTrue(ref.startswith("@xml/"))
                return ET.parse(main / "res" / (ref[1:] + ".xml")).getroot()

            legacy = resource("fullBackupContent")
            modern = resource("dataExtractionRules")
            self.assertEqual(legacy.tag, "full-backup-content")
            self.assertEqual(modern.tag, "data-extraction-rules")
            for mode in (legacy, modern.find("cloud-backup"), modern.find("device-transfer")):
                self.assertIsNotNone(mode)
                self.assertEqual({(e.get("domain"), e.get("path")) for e in mode.findall("exclude")},
                                 {("file", "cache.db"), ("file", "embedded-zerotier"), ("file", "zerotier-networks.json"),
                                  ("external", "zt-diagnostics")})
                self.assertEqual(mode.findall("include"), [])

    def test_preview_and_release_are_separate(self):
        self.assertEqual(args_from([]).application_id, "org.flclashzt.app.preview")
        args = args_from(["--release-candidate", "--version-code", "3000"])
        self.assertEqual(args.application_id, "org.flclashzt.app")
        self.assertFalse(args.networks)
        self.assertFalse(args.lan_diagnostics)

    def test_release_requires_version_and_clean_defaults(self):
        for flags in ([], ["--version-code", "3000", "--lan-diagnostics"],
                      ["--version-code", "3000", "--network", "0123456789abcdef"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                args_from(["--release-candidate", *flags])

    def test_release_payload_privacy(self):
        for root, networks, valid in [
            ("C:/build", "[]", True), ("C:/Users/example", "[]", False),
            ("/home/example", "[]", False), ("/work", '[{"id":"0123456789abcdef"}]', False),
        ]:
            with self.subTest(root=root, networks=networks):
                data = io.BytesIO()
                with zipfile.ZipFile(data, "w") as archive:
                    uri = "file:///" + root.lstrip("/") + "/.dart_tool/flutter_build/dart_plugin_registrant.dart"
                    archive.writestr("lib/arm64-v8a/libapp.so", uri)
                    archive.writestr("assets/zerotier-networks.json", networks)
                if valid:
                    check_defaults(data)
                else:
                    with self.assertRaises(ValueError):
                        check_defaults(data)
