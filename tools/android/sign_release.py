"""Sign a trusted local release candidate separately from Gradle and CI."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

import build_combined as build


def payload(path):
    with zipfile.ZipFile(path) as archive:
        return [(entry.filename, hashlib.sha256(archive.read(entry)).digest())
                for entry in archive.infolist()
                if not re.fullmatch(r"META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))",
                                    entry.filename, re.IGNORECASE)]


def check_defaults(apk):
    with zipfile.ZipFile(apk) as archive:
        if json.loads(archive.read("assets/zerotier-networks.json")) != []:
            raise ValueError("Embedded network configuration in release candidate")
        # Flutter embeds the absolute Dart plugin registrant URI in the AOT image.
        image = archive.read("lib/arm64-v8a/libapp.so")
        if re.search(rb"file:///(?:[A-Za-z]:/Users|Users|home)/[^/]+/[^\x00\r\n]*?dart_plugin_registrant\.dart",
                     image, re.IGNORECASE):
            raise ValueError("Flutter embedded a user directory. Rebuild outside the home directory.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--keystore", required=True, type=Path)
    parser.add_argument("--certificate", required=True, help="Expected signer SHA-256 in hex")
    parser.add_argument("--alias", default="flclashzt")
    args = parser.parse_args()
    password = os.environ.pop("FLCLASHZT_STORE_PASSWORD", None)
    key = args.keystore.resolve(strict=True)
    if key.is_relative_to(build.ROOT):
        parser.error("Keep the keystore outside the repository")
    expected = args.certificate.lower().replace(":", "")
    if not re.fullmatch("[0-9a-f]{64}", expected):
        parser.error("Invalid SHA-256")
    tools = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0"
    signer = ["java", "-jar", tools / "lib/apksigner.jar"]
    aapt = tools / ("aapt.exe" if os.name == "nt" else "aapt")
    candidate = args.directory / "FlClashZT-arm64.apk"
    manifest = args.directory / "sources.json"
    sources = json.loads(manifest.read_text(encoding="utf-8"))
    for field, value in dict(application_id=build.APP_ID, application_name=build.APP_NAME,
                             flclash=build.FLCLASH, mihomo=build.MIHOMO, prism=build.PRISM, zerotier=build.ZEROTIER,
                             lan_diagnostics=False).items():
        if sources[field] != value:
            parser.error(f"Unexpected {field}")
    for name, digest in sources["integration_sources"].items():
        path = (build.HERE / name).resolve()
        if not path.is_relative_to(build.HERE) or build.sha256(path) != digest:
            parser.error(f"Integration source mismatch: {name}")
    app, code = build.apk_identity(aapt, candidate, expected_name=build.APP_NAME)
    if app != build.APP_ID:
        parser.error("Wrong application ID")
    build.check_apk_payload(candidate)
    check_defaults(candidate)
    build.run([*signer, "verify", candidate])
    releases = build.ROOT / "build/releases"
    releases.mkdir(parents=True, exist_ok=True)
    final = releases / f"FlClashZT-{code}"
    if final.exists():
        parser.error("Release directory already exists")
    password = password or getpass.getpass("PKCS12 password: ")
    with tempfile.TemporaryDirectory(dir=releases) as tmp:
        stage = Path(tmp) / final.name
        stage.mkdir()
        apk = stage / f"{final.name}-arm64.apk"
        subprocess.run([*signer, "sign", "--ks", key, "--ks-key-alias", args.alias,
                        "--ks-pass", "stdin", "--v4-signing-enabled", "false",
                        "--out", apk, candidate], input=password + "\n", text=True, check=True)
        info = build.run([*signer, "verify", "--print-certs", apk], capture=True)
        if re.findall(r"Signer #\d+ certificate SHA-256 digest: (\w+)", info) != [expected]:
            parser.error("Unexpected signing certificate")
        if build.apk_identity(aapt, apk, expected_name=build.APP_NAME) != (app, code):
            parser.error("Package identity changed during signing")
        if sorted(payload(candidate)) != sorted(payload(apk)):
            parser.error("APK contents changed during signing")
        shutil.copyfile(manifest, stage / manifest.name)
        revision = build.run(["git", "rev-parse", "HEAD"], cwd=build.ROOT, capture=True).strip()
        (stage / "RELEASE.md").write_text(
            f"# FlClashZT {code}\n\nLocal arm64 build of {app}.\n\n"
            f"Integration HEAD: {revision}\n\nSigner SHA-256: {expected}\n",
            encoding="utf-8", newline="\n")
        (stage / "SHA256SUMS").write_text(
            "".join(f"{build.sha256(p)}  {p.name}\n" for p in sorted(stage.iterdir())),
            encoding="utf-8", newline="\n")
        stage.rename(final)
    print(final / apk.name)


if __name__ == "__main__":
    main()
