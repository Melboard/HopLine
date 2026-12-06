"""Launch the executable from the same disk image the release job uploads."""

import json
import os
import shutil
import signal
from pathlib import Path
import subprocess
import tempfile
import time


APP_PROBE = """
import AppKit
import CoreGraphics

let pid = pid_t(CommandLine.arguments[2])!
if CommandLine.arguments[1] == "hide" {
    exit(NSRunningApplication(processIdentifier: pid)?.hide() == true ? 0 : 1)
}
let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], 0)
    as? [[String: Any]] ?? []
let visible = windows.contains { window in
    guard window[kCGWindowOwnerPID as String] as? Int == Int(pid),
          window[kCGWindowLayer as String] as? Int == 0,
          let bounds = window[kCGWindowBounds as String] as? [String: Any]
    else { return false }
    return (bounds["Width"] as? Double ?? 0) >= 600 && (bounds["Height"] as? Double ?? 0) >= 400
}
exit(visible ? 0 : 1)
"""


def wait_for_window(probe, process, visible):
    deadline = time.monotonic() + 12
    while process.poll() is None and time.monotonic() < deadline:
        result = subprocess.run([probe, "visible", str(process.pid)], check=False, timeout=5)
        if (result.returncode == 0) == visible:
            return
        time.sleep(0.1)
    raise RuntimeError(f"Expected HopLine window visibility to be {visible}")



def verify_update_restart(root, bundle, data, env, probe):
    target = root / "Installed HopLine.app"
    stage = root / "update-stage"
    stage.mkdir()
    incoming = stage / "incoming"
    subprocess.run(["/usr/bin/ditto", bundle, target], check=True)
    subprocess.run(["/usr/bin/ditto", bundle, incoming], check=True)
    new_inode = incoming.stat().st_ino
    relative_executable = Path("Contents/MacOS/HopLine")
    exe = target / relative_executable
    attempt = data / "updates" / "restart-smoke"
    attempt.mkdir(parents=True)
    helper = attempt / "HopLine"
    shutil.copy2(exe, helper)
    (attempt / "install.json").write_text(json.dumps({
        "exe": str(exe), "target": str(target), "stage": str(stage),
        "files": [], "parent": os.getpid(),
    }))

    def installed_processes():
        processes = subprocess.check_output(["ps", "-ax", "-o", "pid=,command="], text=True)
        for line in processes.splitlines():
            pid, command = line.split(maxsplit=1)
            if command.startswith(f"{exe} --update-ready "):
                yield int(pid)

    try:
        result = subprocess.run(
            [helper, "--install-update", attempt], env=env, capture_output=True, text=True, timeout=65,
        )
        if result.returncode:
            raise RuntimeError(f"Update helper failed: {result.stderr}")
        if target.stat().st_ino != new_inode or stage.exists():
            raise RuntimeError("Update did not swap to the new app and remove its backup")
        for pid in installed_processes():
            check = subprocess.run([probe, "visible", str(pid)], check=False, timeout=5)
            if check.returncode == 0:
                print("Signed DMG: update replaced the installed bundle and restarted with a visible window")
                break
        else:
            raise RuntimeError("Updated application has no visible window")
    finally:
        for pid in installed_processes():
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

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
        source = root / "app_probe.swift"
        probe = root / "app-probe"
        source.write_text(APP_PROBE, encoding="utf-8")
        subprocess.run(["swiftc", str(source), "-o", str(probe)], check=True)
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

                    wait_for_window(probe, primary, visible=True)
                    hide = subprocess.run([probe, "hide", str(primary.pid)], check=False, timeout=5)
                    if hide.returncode == 0:
                        wait_for_window(probe, primary, visible=False)
                    else:
                        print("Runner did not permit external app hiding; checking duplicate launch with the visible window.")
                    original = json.loads(endpoints[0].read_text())
                    second = subprocess.run([executable], env=env, capture_output=True, text=True, timeout=8)
                    if second.returncode != 0 or "os error 35" in second.stderr:
                        raise RuntimeError(f"Second launch did not reopen HopLine: {second.stderr}")
                    wait_for_window(probe, primary, visible=True)
                    if json.loads(endpoints[0].read_text()) != original:
                        raise RuntimeError("Second launch replaced or stopped the original HopLine")
                    outcome = "restored the hidden window" if hide.returncode == 0 else "kept the original window"
                    print(f"Signed DMG: first launch displayed a window; second launch {outcome}")
                except Exception:
                    log.seek(0)
                    print(log.read())
                    raise
                finally:
                    if primary.poll() is None:
                        primary.terminate()
                        primary.wait(timeout=6)
            verify_update_restart(root, mount / "HopLine.app", endpoints[0].parent, env, probe)
        finally:
            subprocess.run(["hdiutil", "detach", str(mount)], check=True)


if __name__ == "__main__":
    main()
