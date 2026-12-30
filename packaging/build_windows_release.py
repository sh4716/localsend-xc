"""Build Windows Release binary (`localsend-xc.exe` with static CRT & embedded icon)
and portable green `.zip` archive including full compliance docs."""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from pathlib import Path

APP_NAME = "localsend-xc"
APP_VERSION = "1.0.0"

SCRIPT_DIR = Path(__file__).resolve().parent
RUST_ROOT = SCRIPT_DIR.parent


def main() -> int:
    env = dict(os.environ)
    # 静态链接 MSVC CRT，避免精简版 Win10/11 缺失 vcruntime140.dll
    existing_flags = env.get("RUSTFLAGS", "").strip()
    if "crt-static" not in existing_flags:
        env["RUSTFLAGS"] = f"{existing_flags} -C target-feature=+crt-static".strip()

    cmd = ["cargo", "build", "--release"]
    if not env.get("CI"):
        cmd.extend(["-j", "1"])
    print(f"[WIN-BUILD] Running: {' '.join(cmd)} (RUSTFLAGS={env['RUSTFLAGS']})")
    subprocess.run(cmd, cwd=str(RUST_ROOT), env=env, check=True)

    exe_path = RUST_ROOT / "target" / "release" / f"{APP_NAME}.exe"
    if not exe_path.is_file():
        print(f"[WIN-BUILD] Missing binary: {exe_path}")
        return 1

    dist_dir = RUST_ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    out_exe = dist_dir / f"{APP_NAME}.exe"
    shutil.copy2(exe_path, out_exe)

    zip_path = dist_dir / f"{APP_NAME}-{APP_VERSION}-windows-x86_64.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(exe_path, arcname=f"{APP_NAME}/{APP_NAME}.exe")
        for doc in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"):
            doc_path = RUST_ROOT / doc
            if doc_path.is_file():
                zf.write(doc_path, arcname=f"{APP_NAME}/{doc}")

    print(f"[WIN-BUILD] Standalone .exe : {out_exe} ({out_exe.stat().st_size / 1048576:.2f} MB)")
    print(f"[WIN-BUILD] Portable .zip   : {zip_path} ({zip_path.stat().st_size / 1048576:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
