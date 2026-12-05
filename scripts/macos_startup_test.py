"""Launch the executable from the same disk image the release job uploads."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def main():
    images = list(Path("dist").glob("HopLine-*-macos-*.dmg"))
    if len(images) != 1:
        raise RuntimeError(f"Expected one macOS build, got {images}")

    with tempfile.TemporaryDirectory() as root:
        root = Path(root)
        mount = root / "image"
        home = root / "home"
        mount.mkdir()
        home.mkdir()
        subprocess.run(
            ["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mount), str(images[0])],
            check=True,
        )
        try:
            executable = mount / "HopLine.app" / "Contents" / "MacOS" / "HopLine"
            env = {**os.environ, "HOME": str(home)}
            with (root / "startup.log").open("w+") as log:
                primary = subprocess.Popen([executable], env=env, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 20
                    while primary.poll() is None and time.monotonic() < deadline:
                        endpoints = list(home.rglob("app.endpoint.json"))
                        if endpoints:
                            break
                        time.sleep(0.1)
                    else:
                        raise RuntimeError("HopLine did not initialize its main application")

                    original = json.loads(endpoints[0].read_text())
                    second = subprocess.run([executable], env=env, capture_output=True, text=True, timeout=8)
                    if second.returncode != 0 or "os error 35" in second.stderr:
                        raise RuntimeError(f"Second launch did not reopen HopLine: {second.stderr}")
                    time.sleep(0.4)
                    if primary.poll() is not None or json.loads(endpoints[0].read_text()) != original:
                        raise RuntimeError("Second launch replaced or stopped the original HopLine")
                    print("Signed DMG: first launch initialized; second launch reactivated the original instance")
                except Exception:
                    log.seek(0)
                    print(log.read())
                    raise
                finally:
                    if primary.poll() is None:
                        primary.terminate()
                        primary.wait(timeout=6)
        finally:
            subprocess.run(["hdiutil", "detach", str(mount)], check=True)


if __name__ == "__main__":
    main()
