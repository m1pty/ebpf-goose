#!/usr/bin/env python3
import os
import json
import csv
import argparse
from typing import Dict, Tuple, List, Any

def load_snap(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def diff(before: Dict[str, Any], after: Dict[str, Any]):
    b_files = before["files"]
    a_files = after["files"]

    b_paths = set(b_files.keys())
    a_paths = set(a_files.keys())

    created = sorted(a_paths - b_paths)
    deleted = sorted(b_paths - a_paths)

    modified = []
    unchanged = []
    for p in sorted(b_paths & a_paths):
        b = b_files[p]
        a = a_files[p]
        if (b["size"], b["mtime_ns"], b["mode"]) != (a["size"], a["mtime_ns"], a["mode"]):
            modified.append(p)
        else:
            unchanged.append(p)

    # эвристика rename/move по inode
    renames: List[Tuple[str, str]] = []
    if created and deleted:
        b_inode = {b_files[p]["inode"]: p for p in deleted if p in b_files}
        a_inode = {a_files[p]["inode"]: p for p in created if p in a_files}
        for ino in sorted(set(b_inode.keys()) & set(a_inode.keys())):
            renames.append((b_inode[ino], a_inode[ino]))

        renamed_from = {x[0] for x in renames}
        renamed_to = {x[1] for x in renames}
        created = [p for p in created if p not in renamed_to]
        deleted = [p for p in deleted if p not in renamed_from]

    return {
        "created": created,
        "deleted": deleted,
        "modified": modified,
        "unchanged": unchanged,
        "renamed": renames,
    }

def write_csv(path: str, rows: List[Dict[str, str]]):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["kind","path","before_size","after_size","before_mtime_ns","after_mtime_ns"])
        w.writeheader()
        for r in rows:
            w.writerow(r)

def main():
    ap = argparse.ArgumentParser(description="Сравнение двух снимков fs_snap.py.")
    ap.add_argument("--before", required=True, help="JSON снимок ДО")
    ap.add_argument("--after", required=True, help="JSON снимок ПОСЛЕ")
    ap.add_argument("--out-json", required=True, help="JSON отчёт (в tests/)")
    ap.add_argument("--out-csv", required=True, help="CSV список изменений (в tests/)")
    args = ap.parse_args()

    for p in (args.out_json, args.out_csv):
        if os.path.abspath(p).startswith("/vagrant/"):
            raise SystemExit("Отказ: запись в /vagrant запрещена (read-only). Укажи путь в /home/vagrant/.../tests/")

    before = load_snap(args.before)
    after = load_snap(args.after)

    d = diff(before, after)

    report = {
        "before": os.path.abspath(args.before),
        "after": os.path.abspath(args.after),
        "roots": {"before": before.get("root"), "after": after.get("root")},
        "counts": {
            "before_total": int(before.get("files_total", 0)),
            "after_total": int(after.get("files_total", 0)),
            "modified": len(d["modified"]),
            "created": len(d["created"]),
            "deleted": len(d["deleted"]),
            "renamed": len(d["renamed"]),
            "unchanged": len(d["unchanged"]),
        },
        "lists": d,
    }

    with open(args.out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    # CSV: modified/created/deleted/renamed
    b_files = before["files"]
    a_files = after["files"]
    rows: List[Dict[str, str]] = []

    for p in d["modified"]:
        rows.append({
            "kind": "modified",
            "path": p,
            "before_size": str(b_files[p]["size"]),
            "after_size": str(a_files[p]["size"]),
            "before_mtime_ns": str(b_files[p]["mtime_ns"]),
            "after_mtime_ns": str(a_files[p]["mtime_ns"]),
        })
    for p in d["created"]:
        rows.append({
            "kind": "created",
            "path": p,
            "before_size": "",
            "after_size": str(a_files[p]["size"]),
            "before_mtime_ns": "",
            "after_mtime_ns": str(a_files[p]["mtime_ns"]),
        })
    for p in d["deleted"]:
        rows.append({
            "kind": "deleted",
            "path": p,
            "before_size": str(b_files[p]["size"]),
            "after_size": "",
            "before_mtime_ns": str(b_files[p]["mtime_ns"]),
            "after_mtime_ns": "",
        })
    for old, new in d["renamed"]:
        rows.append({
            "kind": "renamed",
            "path": f"{old} -> {new}",
            "before_size": str(b_files[old]["size"]) if old in b_files else "",
            "after_size": str(a_files[new]["size"]) if new in a_files else "",
            "before_mtime_ns": str(b_files[old]["mtime_ns"]) if old in b_files else "",
            "after_mtime_ns": str(a_files[new]["mtime_ns"]) if new in a_files else "",
        })

    write_csv(args.out_csv, rows)

    c = report["counts"]
    print(f"[fs-diff] before={c['before_total']} after={c['after_total']}")
    print(f"[fs-diff] modified={c['modified']} created={c['created']} deleted={c['deleted']} renamed={c['renamed']}")
    print(f"[fs-diff] out_json={os.path.abspath(args.out_json)}")
    print(f"[fs-diff] out_csv ={os.path.abspath(args.out_csv)}")

if __name__ == "__main__":
    main()
