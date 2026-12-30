"""
Linux ARM64 / x86_64 Single-Binary Rust Packager & Strict ELF <= 2.17 Auditor.

Produces:
  1. Portable green archive `.tar.gz` (stripped ELF + SVG/PNG icons + LICENSE/NOTICE/THIRD_PARTY_LICENSES.txt)
  2. Zero-dependency `.deb` installing to `/opt/localsend-xc/` (empty Depends, LF line endings,
     root:root uid/gid 0, 0755 binary, 0644 icons/desktop/docs)

Strict ELF gate:
  - Target arch matches `aarch64` or `x86_64`
  - Max GLIBC symbol version <= 2.17
  - ZERO `GLIBC_PRIVATE` / `GLIBCXX` symbols
  - DT_NEEDED strictly within minimal Linux base whitelist (zero libstdc++, libssl/libcrypto,
    libGL/libEGL/libvulkan, libgtk/libappindicator/libdbus-1, libX11/libxcb)
"""

from __future__ import annotations

import argparse
import io
import os
import shutil
import stat
import struct
import subprocess
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

APP_NAME = "localsend-xc"
APP_DISPLAY_NAME = "LocalSend Rust"
APP_VERSION = "1.0.0"

SCRIPT_DIR = Path(__file__).resolve().parent
RUST_ROOT = SCRIPT_DIR.parent

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_X86_64 = 62
EM_AARCH64 = 183

ARCH_MAP = {
    "x86_64": EM_X86_64,
    "amd64": EM_X86_64,
    "aarch64": EM_AARCH64,
    "arm64": EM_AARCH64,
}
MACHINE_NAMES = {EM_X86_64: "x86_64", EM_AARCH64: "aarch64"}
DEB_ARCH_MAP = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}
RUST_TRIPLE_MAP = {
    "aarch64": "aarch64-unknown-linux-gnu",
    "arm64": "aarch64-unknown-linux-gnu",
    "x86_64": "x86_64-unknown-linux-gnu",
    "amd64": "x86_64-unknown-linux-gnu",
}

SHT_DYNAMIC = 6
SHT_GNU_VERNEED = 0x6FFFFFFE
DT_NULL = 0
DT_NEEDED = 1

ALLOWED_RUST_HOST_LIBS: Set[str] = {
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libgcc_s.so.1",
    "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
    "linux-vdso.so.1",
}

FORBIDDEN_NEEDED_PREFIXES = (
    "libstdc++.so.",
    "libssl.so.",
    "libcrypto.so.",
    "libGL.so.",
    "libEGL.so.",
    "libGLX.so.",
    "libOpenGL.so.",
    "libGLdispatch.so.",
    "libvulkan.so.",
    "libwebkit2gtk",
    "libgtk-",
    "libgdk-",
    "libappindicator",
    "libayatana-appindicator",
    "libdbus-1.so.",
    "libX11.so.",
    "libxcb",
    "libwayland-",
)


def parse_version_tuple(ver: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for tok in ver.strip().split("."):
        try:
            parts.append(int(tok))
        except ValueError:
            break
    return tuple(parts)


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


@dataclass
class RustElfAudit:
    binary_path: str
    binary_bytes: int
    expected_arch: str
    actual_arch: str
    max_glibc_allowed: str
    max_glibc_found: str
    needed: List[str] = field(default_factory=list)
    glibc_versions: List[str] = field(default_factory=list)
    glibc_private: List[str] = field(default_factory=list)
    glibcxx_versions: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    passed: bool = False


def audit_rust_elf(
    binary_path: Path,
    *,
    expected_arch: str = "aarch64",
    max_glibc: str = "2.17",
) -> RustElfAudit:
    data = binary_path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        return RustElfAudit(
            binary_path=str(binary_path),
            binary_bytes=len(data),
            expected_arch=expected_arch,
            actual_arch="invalid",
            max_glibc_allowed=max_glibc,
            max_glibc_found="N/A",
            errors=[f"不是有效的 ELF64 小端可执行文件：{binary_path}"],
            passed=False,
        )

    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize = struct.unpack_from("<H", data, 58)[0]
    e_shnum = struct.unpack_from("<H", data, 60)[0]
    actual_arch = MACHINE_NAMES.get(e_machine, f"unknown({e_machine})")
    expected_machine = ARCH_MAP[expected_arch.lower()]
    expected_name = MACHINE_NAMES[expected_machine]

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(data):
            break
        _, sh_type, _, _, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_info, sh_entsize))

    needed: List[str] = []
    glibc_set: Set[str] = set()
    glibc_private_set: Set[str] = set()
    glibcxx_set: Set[str] = set()

    for sh_type, sh_offset, sh_size, sh_link, sh_info, sh_entsize in sections:
        if sh_type == SHT_DYNAMIC and sh_link < len(sections):
            _, str_off, str_size, _, _, _ = sections[sh_link]
            dynstr = data[str_off : str_off + str_size]
            step = sh_entsize if sh_entsize >= 16 else 16
            pos = sh_offset
            end = min(len(data), sh_offset + sh_size)
            while pos + 16 <= end:
                d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                pos += step
                if d_tag == DT_NULL:
                    break
                if d_tag == DT_NEEDED:
                    lib = _read_cstr(dynstr, d_val)
                    if lib:
                        needed.append(lib)
        elif sh_type == SHT_GNU_VERNEED and sh_link < len(sections):
            _, str_off, str_size, _, _, _ = sections[sh_link]
            dynstr = data[str_off : str_off + str_size]
            vn_pos = sh_offset
            sec_end = min(len(data), sh_offset + sh_size)
            for _ in range(max(sh_info, 1)):
                if vn_pos + 16 > sec_end:
                    break
                vn_version, vn_cnt, _, vn_aux, vn_next = struct.unpack_from("<HHIII", data, vn_pos)
                if vn_version != 1:
                    break
                vna_pos = vn_pos + vn_aux
                for _ in range(vn_cnt):
                    if vna_pos + 16 > sec_end:
                        break
                    _, _, _, vna_name, vna_next = struct.unpack_from("<IHHII", data, vna_pos)
                    ver = _read_cstr(dynstr, vna_name)
                    if ver == "GLIBC_PRIVATE":
                        glibc_private_set.add(ver)
                    elif ver.startswith("GLIBC_"):
                        glibc_set.add(ver[6:])
                    elif ver.startswith("GLIBCXX_"):
                        glibcxx_set.add(ver[8:])
                    if vna_next == 0:
                        break
                    vna_pos += vna_next
                if vn_next == 0:
                    break
                vn_pos += vn_next

    glibc_sorted = sorted(glibc_set, key=parse_version_tuple)
    max_found = glibc_sorted[-1] if glibc_sorted else "N/A"
    errors: List[str] = []

    if e_machine != expected_machine:
        errors.append(f"架构不匹配：实际为 {actual_arch}，期望 {expected_name}")
    if glibc_sorted and parse_version_tuple(max_found) > parse_version_tuple(max_glibc):
        errors.append(f"GLIBC 符号超限：最高 GLIBC_{max_found} > 允许上限 {max_glibc}")
    if glibc_private_set:
        errors.append(f"禁止引用 GLIBC_PRIVATE 符号：{sorted(glibc_private_set)}")
    if glibcxx_set:
        errors.append(f"禁止依赖 C++ 运行库 GLIBCXX：{sorted(glibcxx_set)}")

    for dep in needed:
        if any(dep.startswith(p) for p in FORBIDDEN_NEEDED_PREFIXES):
            errors.append(f"命中禁用动态库依赖：{dep}")
        elif dep not in ALLOWED_RUST_HOST_LIBS:
            errors.append(f"发现非白名单宿主动态库依赖：{dep}")

    return RustElfAudit(
        binary_path=str(binary_path),
        binary_bytes=len(data),
        expected_arch=expected_name,
        actual_arch=actual_arch,
        max_glibc_allowed=max_glibc,
        max_glibc_found=max_found,
        needed=needed,
        glibc_versions=glibc_sorted,
        glibc_private=sorted(glibc_private_set),
        glibcxx_versions=sorted(glibcxx_set),
        errors=errors,
        passed=(len(errors) == 0),
    )


def _ar_entry(name: str, payload: bytes, mtime: int) -> bytes:
    header = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    assert len(header) == 60
    pad = b"\n" if (len(payload) % 2 == 1) else b""
    return header + payload + pad


def _normalize_tarinfo(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = int(ti.mtime)
    ti.pax_headers = {}
    return ti


def _make_dir_tarinfo(name: str, mtime: int) -> tarfile.TarInfo:
    di = tarfile.TarInfo(name=name)
    di.type = tarfile.DIRTYPE
    di.mode = 0o755
    di.mtime = mtime
    return _normalize_tarinfo(di)


def _add_bytes_file(tar: tarfile.TarFile, arcname: str, content: bytes, mode: int, mtime: int) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(content)
    ti.mode = mode
    ti.mtime = mtime
    _normalize_tarinfo(ti)
    tar.addfile(ti, io.BytesIO(content))


def _build_postinst() -> bytes:
    return (
        "#!/bin/sh\n"
        "set -e\n"
        f"chmod 0755 /opt/{APP_NAME}/{APP_NAME} || true\n"
        f'DESKTOP_SRC="/usr/share/applications/{APP_NAME}.desktop"\n'
        'if [ -f "$DESKTOP_SRC" ] && [ -r /etc/passwd ]; then\n'
        '    while IFS=: read -r u_name _pw u_uid u_gid _gecos u_home _sh; do\n'
        '        case "$u_uid" in ""|*[!0-9]*) continue ;; esac\n'
        '        if [ "$u_uid" -ge 1000 ] && [ "$u_name" != "nobody" ] && [ -d "$u_home" ]; then\n'
        '            desk=""\n'
        '            [ -d "$u_home/桌面" ] && desk="$u_home/桌面"\n'
        '            [ -z "$desk" ] && [ -d "$u_home/Desktop" ] && desk="$u_home/Desktop"\n'
        '            if [ -n "$desk" ]; then\n'
        f'                cp -f "$DESKTOP_SRC" "$desk/{APP_NAME}.desktop" || true\n'
        f'                chown "$u_uid:$u_gid" "$desk/{APP_NAME}.desktop" 2>/dev/null || true\n'
        f'                chmod 755 "$desk/{APP_NAME}.desktop" || true\n'
        f'                su - "$u_name" -c "gio set \'$desk/{APP_NAME}.desktop\' metadata::trusted true" 2>/dev/null || true\n'
        '            fi\n'
        '        fi\n'
        '    done < /etc/passwd\n'
        'fi\n'
        "command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true\n"
        "command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -f /usr/share/icons/hicolor || true\n"
        "exit 0\n"
    ).encode("utf-8")


def _build_prerm() -> bytes:
    return (
        "#!/bin/sh\n"
        "set -e\n"
        'if [ "${1:-}" = "remove" ] || [ "${1:-}" = "upgrade" ]; then\n'
        f'    pkill -TERM -x "{APP_NAME}" 2>/dev/null || true\n'
        "fi\n"
        "exit 0\n"
    ).encode("utf-8")


def _build_postrm() -> bytes:
    return (
        "#!/bin/sh\n"
        "set -e\n"
        'if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ]; then\n'
        '    if [ -r /etc/passwd ]; then\n'
        '        while IFS=: read -r u_name _pw u_uid _gid _gecos u_home _sh; do\n'
        '            case "$u_uid" in ""|*[!0-9]*) continue ;; esac\n'
        '            if [ "$u_uid" -ge 1000 ] && [ "$u_name" != "nobody" ]; then\n'
        f'                rm -f "$u_home/桌面/{APP_NAME}.desktop" "$u_home/Desktop/{APP_NAME}.desktop" || true\n'
        '            fi\n'
        '        done < /etc/passwd\n'
        '    fi\n'
        "    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true\n"
        "fi\n"
        "exit 0\n"
    ).encode("utf-8")


def build_tar_and_deb(bin_path: Path, out_dir: Path, arch: str) -> Tuple[Path, Path, int]:
    deb_arch = DEB_ARCH_MAP[arch]
    mtime = int(time.time())
    out_dir.mkdir(parents=True, exist_ok=True)

    svg_bytes = (SCRIPT_DIR / f"{APP_NAME}.svg").read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
    png_bytes = (SCRIPT_DIR / f"{APP_NAME}.png").read_bytes()
    desktop_bytes = (SCRIPT_DIR / f"{APP_NAME}.desktop").read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
    bin_bytes = bin_path.read_bytes()

    docs: List[Tuple[str, bytes]] = []
    for doc_name in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"):
        p = RUST_ROOT / doc_name
        if p.is_file():
            docs.append((doc_name, p.read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")))

    # 1. Portable green .tar.gz (explicit root:root, 0755 binary, 0644 assets/docs)
    tar_path = out_dir / f"{APP_NAME}-{APP_VERSION}-linux-{arch}.tar.gz"
    with tarfile.open(tar_path, "w:gz", format=tarfile.GNU_FORMAT, compresslevel=6) as tf:
        tf.addfile(_make_dir_tarinfo(f"{APP_NAME}/", mtime))
        _add_bytes_file(tf, f"{APP_NAME}/{APP_NAME}", bin_bytes, 0o755, mtime)
        _add_bytes_file(tf, f"{APP_NAME}/{APP_NAME}.svg", svg_bytes, 0o644, mtime)
        _add_bytes_file(tf, f"{APP_NAME}/{APP_NAME}.png", png_bytes, 0o644, mtime)
        for doc_name, doc_bytes in docs:
            _add_bytes_file(tf, f"{APP_NAME}/{doc_name}", doc_bytes, 0o644, mtime)

    # 2. Zero-dep .deb
    total_bytes = len(bin_bytes) + len(svg_bytes) + len(png_bytes) + len(desktop_bytes) + sum(len(b) for _, b in docs)
    installed_kb = max(1, (total_bytes + 1023) // 1024)

    control_txt = (
        f"Package: {APP_NAME}\n"
        f"Version: {APP_VERSION}\n"
        f"Section: net\n"
        f"Priority: optional\n"
        f"Architecture: {deb_arch}\n"
        f"Installed-Size: {installed_kb}\n"
        f"Maintainer: LocalSend Rust Community <https://github.com/localsend/localsend>\n"
        f"Description: {APP_DISPLAY_NAME} (纯 Rust 零依赖单文件版)\n"
        f" 非官方社区第三方纯 Rust 重构版（基于 LocalSend Apache-2.0）。\n"
        f" 纯 CPU 软件渲染、零 OpenSSL/GTK/C++ 依赖、GLIBC <= 2.17，兼容银河麒麟 V10 与统信 UOS 20。\n"
    ).encode("utf-8")

    control_buf = io.BytesIO()
    with tarfile.open(fileobj=control_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as ctar:
        ctar.addfile(_make_dir_tarinfo("./", mtime))
        _add_bytes_file(ctar, "./control", control_txt, 0o644, mtime)
        _add_bytes_file(ctar, "./postinst", _build_postinst(), 0o755, mtime)
        _add_bytes_file(ctar, "./prerm", _build_prerm(), 0o755, mtime)
        _add_bytes_file(ctar, "./postrm", _build_postrm(), 0o755, mtime)

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:xz", format=tarfile.GNU_FORMAT, preset=6) as dtar:
        seen: Set[str] = set()

        def ensure_dir(rel_dir: str) -> None:
            if "." not in seen:
                seen.add(".")
                dtar.addfile(_make_dir_tarinfo("./", mtime))
            cur = "."
            for part in [p for p in rel_dir.strip("./").split("/") if p and p != "."]:
                cur = f"{cur}/{part}"
                if cur not in seen:
                    seen.add(cur)
                    dtar.addfile(_make_dir_tarinfo(f"{cur}/", mtime))

        ensure_dir(f"./opt/{APP_NAME}")
        _add_bytes_file(dtar, f"./opt/{APP_NAME}/{APP_NAME}", bin_bytes, 0o755, mtime)

        ensure_dir("./usr/local/bin")
        link_ti = tarfile.TarInfo(name=f"./usr/local/bin/{APP_NAME}")
        link_ti.type = tarfile.SYMTYPE
        link_ti.linkname = f"/opt/{APP_NAME}/{APP_NAME}"
        link_ti.mode = 0o777
        link_ti.mtime = mtime
        _normalize_tarinfo(link_ti)
        dtar.addfile(link_ti)

        ensure_dir("./usr/share/applications")
        _add_bytes_file(dtar, f"./usr/share/applications/{APP_NAME}.desktop", desktop_bytes, 0o644, mtime)

        ensure_dir("./usr/share/icons/hicolor/scalable/apps")
        _add_bytes_file(
            dtar,
            f"./usr/share/icons/hicolor/scalable/apps/{APP_NAME}.svg",
            svg_bytes,
            0o644,
            mtime,
        )

        ensure_dir("./usr/share/icons/hicolor/256x256/apps")
        _add_bytes_file(
            dtar,
            f"./usr/share/icons/hicolor/256x256/apps/{APP_NAME}.png",
            png_bytes,
            0o644,
            mtime,
        )

        ensure_dir(f"./usr/share/doc/{APP_NAME}")
        for doc_name, doc_bytes in docs:
            _add_bytes_file(dtar, f"./usr/share/doc/{APP_NAME}/{doc_name}", doc_bytes, 0o644, mtime)

    deb_path = out_dir / f"{APP_NAME}_{APP_VERSION}_{deb_arch}.deb"
    with open(deb_path, "wb") as f:
        f.write(b"!<arch>\n")
        f.write(_ar_entry("debian-binary", b"2.0\n", mtime))
        f.write(_ar_entry("control.tar.gz", control_buf.getvalue(), mtime))
        f.write(_ar_entry("data.tar.xz", data_buf.getvalue(), mtime))

    return tar_path, deb_path, installed_kb


def _build_env_with_zig() -> Dict[str, str]:
    env = dict(os.environ)
    if shutil.which("zig", path=env.get("PATH")):
        return env
    try:
        import ziglang  # type: ignore

        cand = Path(ziglang.__file__).resolve().parent
        if (cand / "zig.exe").is_file() or (cand / "zig").is_file():
            env["PATH"] = f"{cand}{os.pathsep}{env.get('PATH', '')}"
            return env
    except Exception:
        pass
    return env


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="构建 LocalSend Rust Linux 单文件包与 ELF <= 2.17 审计")
    parser.add_argument("--arch", default="aarch64", choices=["aarch64", "x86_64"])
    parser.add_argument("--binary", default="", help="已有 Linux ELF 路径（跳过编译）")
    parser.add_argument("--glibc-target", default="2.17")
    parser.add_argument("--max-glibc", default="2.17")
    parser.add_argument("--output-dir", default=str(RUST_ROOT / "dist"))
    parser.add_argument("--audit-only", action="store_true")
    args = parser.parse_args(argv)

    triple = RUST_TRIPLE_MAP[args.arch]
    if args.binary:
        bin_path = Path(args.binary).expanduser().resolve()
    else:
        build_env = _build_env_with_zig()
        target_spec = f"{triple}.{args.glibc_target}"
        cmd = ["cargo", "zigbuild", "--release", "--target", target_spec]
        if not os.environ.get("CI"):
            cmd.extend(["-j", "1"])
        print(f"[BUILD] Running: {' '.join(cmd)}")
        subprocess.run(cmd, cwd=str(RUST_ROOT), env=build_env, check=True)
        bin_path = RUST_ROOT / "target" / triple / "release" / APP_NAME

    if not bin_path.is_file():
        print(f"[BUILD] 找不到编译产物：{bin_path}")
        return 1

    report = audit_rust_elf(bin_path, expected_arch=args.arch, max_glibc=args.max_glibc)
    print("=" * 72)
    print(f"[RUST ELF AUDIT] Binary        : {report.binary_path} ({report.binary_bytes / 1048576:.2f} MB)")
    print(f"[RUST ELF AUDIT] Arch          : {report.actual_arch} (expected {report.expected_arch})")
    print(f"[RUST ELF AUDIT] GLIBC Max     : {report.max_glibc_found} (limit {report.max_glibc_allowed})")
    print(f"[RUST ELF AUDIT] GLIBC Vers    : {', '.join(report.glibc_versions)}")
    print(f"[RUST ELF AUDIT] GLIBC_PRIVATE : {report.glibc_private or 'NONE'}")
    print(f"[RUST ELF AUDIT] GLIBCXX       : {report.glibcxx_versions or 'NONE'}")
    print(f"[RUST ELF AUDIT] DT_NEEDED     : {', '.join(report.needed)}")
    print(f"[RUST ELF AUDIT] Status        : {'PASS' if report.passed else 'FAIL'}")
    print("=" * 72)
    if not report.passed:
        for e in report.errors:
            print(f"  [FAIL] {e}")
        return 1
    if args.audit_only:
        return 0

    out_dir = Path(args.output_dir).resolve()
    tar_path, deb_path, installed_kb = build_tar_and_deb(bin_path, out_dir, args.arch)
    print(f"[BUILD] Installed-Size   : {installed_kb} KB")
    print(f"[BUILD] Portable .tar.gz : {tar_path} ({tar_path.stat().st_size / 1048576:.2f} MB)")
    print(f"[BUILD] Zero-dep .deb    : {deb_path} ({deb_path.stat().st_size / 1048576:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
