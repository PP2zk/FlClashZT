import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile


spec = importlib.util.spec_from_file_location("combined", Path(__file__).resolve().parents[1] / "build_combined.py")
combined = importlib.util.module_from_spec(spec)
spec.loader.exec_module(combined)


class BuildCleanupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = self.root / "flclash"
        self.build = self.app / "build"
        self.stage = self.build / "app/intermediates"
        self.lib = self.stage / "merged_native_libs/release/out/lib/arm64-v8a/libclash.so"
        self.candidate = self.build / "app/outputs/flutter-apk/app-arm64-v8a-release.apk"
        self.final = self.root / "FlClashZT-arm64.apk"

    @staticmethod
    def write(path, data=b"preserve"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def fake_run(self, command, **kwargs):
        if command[1] == "-d":
            return " (NEEDED) Shared library: [libc.so]"
        if command[1] == "build":
            self.write(self.lib, b"clash")
            self.candidate.parent.mkdir(parents=True)
            with zipfile.ZipFile(self.candidate, "w") as apk:
                apk.writestr("lib/arm64-v8a/libclash.so", b"clash")
                apk.writestr("lib/arm64-v8a/librust_api.so", b"core")
                apk.writestr("assets/flutter_assets/assets/data/GEOIP.dat", b"geo")
                for source in combined.NOTICES:
                    apk.write(source, "assets/flclashzt-licenses/" + source.name)
        if command[1] == "dump":
            return "package: name='org.flclashzt.app.preview' versionCode='5126'\napplication-label:'FlClashZT'"

    def package(self, *flags, runner=None):
        args = combined.args_from(["--output", str(self.root), "--version-code", "5126", *flags])
        with patch.object(combined, "sdk_paths", return_value=(Path("clang"),)), \
                patch.object(combined, "FONT_HASHES", {}), \
                patch.object(combined, "run", side_effect=runner or self.fake_run):
            combined.package_apk(args, args.output / "flclash", self.root, "flutter", "aapt", "signer")

    def test_missing_cpp_runtime_blocks_delivery(self):
        def dynamic(command, **kwargs):
            if command[1] == "-d":
                return " (NEEDED) Shared library: [libc++_shared.so]"
            return self.fake_run(command, **kwargs)

        with self.assertRaisesRegex(ValueError, "requires missing"):
            self.package(runner=dynamic)
        self.assertFalse(self.final.exists())
        self.assertTrue(self.lib.exists())

    def test_verified_release_only(self):
        keep = [
            self.root / "sources.json", self.root / "zt-build/libzerotiercore.a",
            self.app / ".dart_tool/flutter_build/hash/app.dill", self.app / "android/.gradle/cache",
            self.build / "app/outputs/mapping/release/mapping.txt",
            self.build / "app/outputs/native-debug-symbols/release/native-debug-symbols.zip",
            self.stage / "native_symbol_tables/release/out/libclash.so.sym",
            self.stage / "merged_native_libs/debug/libclash.so",
            self.stage / "incremental/release/cache.bin",
            self.lib.with_name("unstripped.so"), self.lib.with_name("local.patch"),
            self.lib.with_name("key.jks"), self.lib.with_name("keep.apk"),
        ]
        asset = self.stage / "assets/release/mergeReleaseAssets/flutter_assets/assets/data/GEOIP.dat"
        keep.append(self.stage / "flutter/release/flutter_assets/assets/data/GEOIP.dat")
        lint = self.build / "core/intermediates/local_aar_for_lint/release/out.aar"

        def runner(command, **kwargs):
            if command[1] == "build":
                for path in keep:
                    self.write(path)
                self.write(asset, b"geo")
                self.write(lint)
            return self.fake_run(command, **kwargs)

        self.package(runner=runner)
        self.assertEqual(self.final.read_bytes(), self.candidate.read_bytes())
        for path in keep:
            self.assertEqual(path.read_bytes(), b"preserve", path)
        for path in (asset, lint, self.lib):
            self.assertFalse(path.exists(), path)

    def test_opt_out(self):
        self.package("--keep-intermediates")
        self.assertTrue(self.lib.exists())

    def test_existing_build(self):
        self.build.mkdir(parents=True)
        self.package()
        self.assertTrue(self.lib.exists())

    def test_failed_verification(self):
        def fail(command, **kwargs):
            if "verify" in command:
                raise subprocess.CalledProcessError(1, "apksigner")
            return self.fake_run(command, **kwargs)
        with self.assertRaises(subprocess.CalledProcessError):
            self.package(runner=fail)
        self.assertTrue(self.lib.exists())
        self.assertFalse(self.final.exists())

    def test_bad_copy(self):
        with patch.object(combined.shutil, "copyfile", side_effect=lambda src, dst: dst.write_bytes(b"bad")):
            with self.assertRaisesRegex(ValueError, "Final APK differs"):
                self.package()
        self.assertTrue(self.lib.exists())

    def test_locked_file_does_not_invalidate_verified_apk(self):
        with patch.object(Path, "unlink", side_effect=PermissionError("locked")), \
                patch("sys.stderr") as stderr:
            self.package()
            self.assertTrue(any("Cleanup skipped" in str(call) for call in stderr.write.call_args_list))
        self.assertTrue(self.lib.exists())
        self.assertEqual(self.final.read_bytes(), self.candidate.read_bytes())

    def test_external_directory_and_hard_link(self):
        self.package("--keep-intermediates")
        external = self.write(self.root / "outside/release/classes.dex")
        link = self.stage / "dex"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(external.parent.parent), str(link))
        else:
            link.symlink_to(external.parent.parent, target_is_directory=True)
        hard = self.lib.with_name("copy.so")
        os.link(self.lib, hard)
        combined.cleanup_intermediates(self.root, self.final)
        self.assertTrue(external.is_file() and link.is_dir())
        self.assertTrue(self.lib.samefile(hard))

    def test_prepare_only(self):
        with patch.object(combined, "prepare", return_value=(self.app, self.root / "zerotier")), \
                patch.object(combined, "build") as build, patch.object(combined, "cleanup_intermediates") as clean:
            self.assertEqual(combined.main(["--prepare-only"]), 0)
            build.assert_not_called()
            clean.assert_not_called()
