"""Generate THIRD_PARTY_LICENSES.txt directly from `cargo metadata`."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    res = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    meta = json.loads(res.stdout)
    pkgs = sorted(
        (p for p in meta["packages"] if p["name"] != "localsend-xc"),
        key=lambda p: (p["name"].lower(), p["version"]),
    )

    lines = [
        "THIRD-PARTY SOFTWARE LICENSES (localsend-xc)",
        "=" * 76,
        f"Total third-party Rust crates: {len(pkgs)}",
        "Generated automatically from `cargo metadata --locked`.",
        "=" * 76,
        "",
    ]

    for p in pkgs:
        name = p["name"]
        ver = p["version"]
        lic = p.get("license") or p.get("license_file") or "See crate repository"
        repo = p.get("repository") or p.get("homepage") or ""
        authors = ", ".join(p.get("authors") or [])
        lines.append(f"- {name} v{ver}")
        lines.append(f"  License   : {lic}")
        if authors:
            lines.append(f"  Authors   : {authors}")
        if repo:
            lines.append(f"  Repository: {repo}")
        lines.append("")

    out_path = ROOT / "THIRD_PARTY_LICENSES.txt"
    out_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"[LICENSES] Wrote {out_path} ({len(pkgs)} crates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
