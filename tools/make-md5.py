#!/usr/bin/env python3
"""Generate WordPress-style MD5 checksum JSON for any folder.

Output format matches this repository's checksum.json files:
{
  "relative/path.php": "md5hex"
}
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


DEFAULT_EXCLUDED_DIRS = {".git", "node_modules", "vendor"}


def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def should_skip(path: Path, root: Path, excluded_dirs: set[str]) -> bool:
    relative_parts = path.relative_to(root).parts
    return any(part in excluded_dirs for part in relative_parts[:-1])


def build_checksums(root: Path, excluded_dirs: set[str]) -> dict[str, str]:
    checksums: dict[str, str] = {}

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if should_skip(path, root, excluded_dirs):
            continue

        relative_path = path.relative_to(root).as_posix()
        checksums[relative_path] = md5_file(path)

    return checksums


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate MD5 checksum.json for any folder.",
    )
    parser.add_argument(
        "source",
        type=Path,
        help="Folder to hash, e.g. /Users/linh/Downloads/fusion-core",
    )
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        help="Output JSON path. Default: <source>/checksum.json",
    )
    parser.add_argument(
        "--include-vendor",
        action="store_true",
        help="Include vendor and node_modules folders.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = args.source.expanduser().resolve()

    if not root.is_dir():
        print(f"Directory not found: {root}")
        return 1

    output = args.output.expanduser().resolve() if args.output else root / "checksum.json"
    excluded_dirs = set() if args.include_vendor else DEFAULT_EXCLUDED_DIRS
    checksums = build_checksums(root, excluded_dirs)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(checksums, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"Wrote: {output}")
    print(f"Source: {root}")
    print(f"Files: {len(checksums)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
