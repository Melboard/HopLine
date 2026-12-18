"""Fetch pinned runtime resources and package a platform build."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import time
import tomllib
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PINS = json.loads((ROOT / "scripts" / "upstream.json").read_text(encoding="utf-8"))


def download(url, digest=None):
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "HopLine-packaging"}), timeout=60) as response:
                data = response.read()
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    if digest and hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch for {url}")
    return data


def fetch(target):
    runtime = DIST / "runtime"
    rules = runtime / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    core = PINS["mihomo"]
    version = core["version"]
    asset, fmt, digest = core["assets"][target]
    filename = f"mihomo-{asset}-{version}.{fmt}"
    raw = download(f"https://github.com/MetaCubeX/mihomo/releases/download/{version}/{filename}", digest)
    if fmt == "zip":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            executable = next(name for name in archive.namelist() if name.endswith(".exe"))
            (runtime / "mihomo.exe").write_bytes(archive.read(executable))
    else:
        executable = runtime / "mihomo"
        executable.write_bytes(gzip.decompress(raw))
        executable.chmod(0o755)
    xray = PINS["xray"]
    asset, digest = xray["assets"][target]
    release = xray["version"]
    raw = download(f"https://github.com/XTLS/Xray-core/releases/download/{release}/Xray-{asset}.zip", digest)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        binary = runtime / ("xray.exe" if target.startswith("windows-") else "xray")
        binary.write_bytes(archive.read(binary.name))
        binary.chmod(0o755)
        (runtime / "Xray-LICENSE.txt").write_bytes(archive.read("LICENSE"))
    rule_pin = PINS["rules"]["commit"]
    rule_source = PINS["rules"]["source_commit"]
    raw_rules = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{rule_pin}"
    for name, (location, digest) in PINS["rules"]["assets"].items():
        (rules / f"{name}.list").write_bytes(download(f"{raw_rules}/geo/{location}.list", xray["lists"][name]))
        (rules / f"{name}.mrs").write_bytes(download(f"{raw_rules}/geo/{location}.mrs", digest))
    (runtime / "Mihomo-LICENSE.txt").write_bytes(
        download(f"https://raw.githubusercontent.com/MetaCubeX/mihomo/{version}/LICENSE")
    )
    (runtime / "MetaCubeX-Rules-LICENSE.txt").write_bytes(
        download(f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{rule_source}/LICENSE")
    )
    (runtime / "SOURCES.txt").write_text(
        "HopLine runs either Mihomo or Xray-core as a separate executable.\n"
        "The executable and geographic rule data are distributed as separate works.\n\n"
        "Mihomo (GPL-3.0)\n"
        f"https://github.com/MetaCubeX/mihomo/archive/refs/tags/{version}.tar.gz\n\n"
        "Xray-core (MPL-2.0)\n"
        f"https://github.com/XTLS/Xray-core/archive/refs/tags/{release}.tar.gz\n\n"
        "MetaCubeX initial MRS and list files (GPL-3.0)\n"
        f"https://github.com/MetaCubeX/meta-rules-dat/tree/{rule_pin}/geo\n"
        f"https://github.com/MetaCubeX/meta-rules-dat/tree/{rule_source}/.github/workflows\n"
        "https://github.com/gfwlist/gfwlist\n",
        encoding="utf-8",
    )


def resources(folder):
    shutil.copytree(DIST / "runtime", folder, dirs_exist_ok=True)
    shutil.copy2(ROOT / "LICENSE", folder / "HopLine-LICENSE.txt")
    for license_file in (ROOT / "assets").glob("*-OFL.txt"):
        shutil.copy2(license_file, folder)


def package(target, binary, tag):
    version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    if tag and tag != f"v{version}":
        raise ValueError(f"Expected Git tag v{version}, got {tag}")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Invalid version: {version}")
    artifact = f"HopLine-{version}-{target}"
    stage = DIST / "stage"
    stage.mkdir(parents=True, exist_ok=True)
    if target.startswith("macos-"):
        bundle = stage / "HopLine.app"
        contents = bundle / "Contents"
        exec_dir = contents / "MacOS"
        res = contents / "Resources"
        exec_dir.mkdir(parents=True, exist_ok=True)
        resources(res)
        shutil.copy2(binary, exec_dir / "HopLine")
        shutil.copy2(ROOT / "assets" / "HopLine.icns", res)
        info = {
            "CFBundleName": "HopLine", "CFBundleDisplayName": "HopLine",
            "CFBundleExecutable": "HopLine", "CFBundleIdentifier": "com.melboard.hopline",
            "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version,
            "CFBundleVersion": version, "CFBundleIconFile": "HopLine.icns",
            "LSMinimumSystemVersion": "11.0", "NSHighResolutionCapable": True,
        }
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        for name in ("mihomo", "xray"):
            subprocess.run(["codesign", "--force", "--sign", "-", str(res / name)], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", str(bundle)], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(bundle)], check=True)
        (stage / "Applications").symlink_to("/Applications")
        output = DIST / f"{artifact}.dmg"
        subprocess.run([
            "hdiutil", "create", "-ov", "-format", "UDZO", "-volname", "HopLine",
            "-srcfolder", str(stage), str(output)
        ], check=True)
    else:
        bundle = stage / "HopLine"
        resources(bundle)
        windows = target.startswith("windows-")
        shutil.copy2(binary, bundle / ("HopLine.exe" if windows else "HopLine"))
        if windows:
            output = DIST / f"{artifact}.zip"
            with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=8) as archive:
                for path in sorted(bundle.rglob("*")):
                    if path.is_file():
                        archive.write(path, path.relative_to(stage).as_posix())
        else:
            output = DIST / f"{artifact}.tar.gz"
            with tarfile.open(output, "w:gz") as archive:
                archive.add(bundle, arcname="HopLine")
    print(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["fetch", "package"])
    parser.add_argument("target", choices=PINS["mihomo"]["assets"])
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args()
    if args.action == "fetch":
        fetch(args.target)
    elif args.binary is None:
        parser.error("package requires --binary")
    else:
        package(args.target, args.binary, args.tag)


if __name__ == "__main__":
    main()
