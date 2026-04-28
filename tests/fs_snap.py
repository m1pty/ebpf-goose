#!/usr/bin/env python3
import os
import json
import argparse
from dataclasses import dataclass, asdict
from typing import Dict

@dataclass(frozen=True)
class FileMeta:
    size: int
    mtime_ns: int
    mode: int
    inode: int

def snapshot_tree(root: str, follow_symlinks: bool = False) -> Dict[str, FileMeta]:
    root = os.path.abspath(root)
    snap: Dict[str, FileMeta] = {}

    for dirpath, _, filenames in os.walk(root, followlinks=follow_symlinks):
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                st = os.stat(full, follow_symlinks=follow_symlinks)
            except FileNotFoundError:
                continue
            rel = os.path.relpath(full, root)
            snap[rel] = FileMeta(
                size=st.st_size,
                mtime_ns=getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)),
                mode=st.st_mode,
                inode=st.st_ino,
            )
    return snap

def main():
    ap = argparse.ArgumentParser(description="Снять состояние дерева файлов (быстрый stat-снимок).")
    ap.add_argument("--root", required=True, help="Каталог для снимка")
    ap.add_argument("--out", required=True, help="Файл JSON для сохранения снимка (рекомендуется в tests/)")
    ap.add_argument("--follow-symlinks", action="store_true")
    args = ap.parse_args()

    out_abs = os.path.abspath(args.out)
    # (опционально) защита от записи в /vagrant
    if out_abs.startswith("/vagrant/"):
        raise SystemExit("Отказ: запись в /vagrant запрещена (read-only). Укажи путь в /home/vagrant/.../tests/")

    root_abs = os.path.abspath(args.root)
    snap = snapshot_tree(root_abs, follow_symlinks=args.follow_symlinks)

    payload = {
        "root": root_abs,
        "files_total": len(snap),
        "files": {p: asdict(m) for p, m in snap.items()},
    }

    os.makedirs(os.path.dirname(out_abs) or ".", exist_ok=True)
    with open(out_abs, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    print(f"[fs-snap] root={root_abs} files={len(snap)} out={out_abs}")

if __name__ == "__main__":
    main()
