#!/usr/bin/env python3

import argparse
import csv
from collections import Counter, defaultdict

EVENT_CODES = {
    "Open": 0,
    "Crea": 1,
    "Del": 2,
    "Read": 3,
    "Write": 4,
    "Ren": 5,
    "Mmap": 6,
    "Chmod": 7,
    "Enc": 8,
    "Rand": 9,
    "Lseek": 10,
    "Scan": 11,
}

EVENT_NAMES = {v: k for k, v in EVENT_CODES.items()}

BITS_PER_EVENT = 4
EVENT_MASK = 0xF
BITMAP_INIT = 0xFFFFFFFF


def normalize_path(p: str) -> str:
    while p.startswith("//"):
        p = p[1:]
    return p


def bitmap_to_codes_newest_first(bitmap: int, max_events: int = 8):
    if bitmap == BITMAP_INIT:
        return []

    out = []
    for i in range(max_events):
        t = (bitmap >> (i * BITS_PER_EVENT)) & EVENT_MASK
        if t == EVENT_MASK:
            break
        if t not in EVENT_NAMES:
            break
        out.append(t)

    return out


def encode_chrono_pattern(seq):
    bitmap = 0
    for i, code in enumerate(reversed(seq)):
        bitmap |= int(code) << (i * BITS_PER_EVENT)

    mask = (1 << (len(seq) * BITS_PER_EVENT)) - 1
    return bitmap, mask


def parse_args():
    p = argparse.ArgumentParser(
        description="Collect compressed N-gram statistics from detector.csv"
    )
    p.add_argument("csv_path")
    p.add_argument("--root", default="", help="Only include paths under this root, e.g. /protected")
    p.add_argument("--min-n", type=int, default=2)
    p.add_argument("--max-n", type=int, default=8)
    p.add_argument("--top", type=int, default=30)
    p.add_argument("--ending", default="", help="Only include ngrams whose newest event has this type, e.g. Ren")
    p.add_argument("--contains", default="", help="Only include ngrams containing this event type, e.g. Ren")
    return p.parse_args()


def main():
    args = parse_args()

    counters = {n: Counter() for n in range(args.min_n, args.max_n + 1)}
    examples = defaultdict(list)

    ending_code = None
    if args.ending:
        ending_code = EVENT_CODES.get(args.ending)
        if ending_code is None:
            raise SystemExit(f"Unknown --ending event: {args.ending}")

    contains_code = None
    if args.contains:
        contains_code = EVENT_CODES.get(args.contains)
        if contains_code is None:
            raise SystemExit(f"Unknown --contains event: {args.contains}")

    with open(args.csv_path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)

        required = {"BITMAP_U32", "FILENAME"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise SystemExit(f"CSV missing required columns: {sorted(missing)}")

        for row in reader:
            path = normalize_path(row.get("FILENAME", ""))

            if args.root:
                root = normalize_path(args.root.rstrip("/"))
                if not (path == root or path.startswith(root + "/")):
                    continue

            try:
                bitmap = int(row["BITMAP_U32"])
            except Exception:
                continue

            newest_first = bitmap_to_codes_newest_first(bitmap)
            if not newest_first:
                continue

            if ending_code is not None and newest_first[0] != ending_code:
                continue

            for n in range(args.min_n, args.max_n + 1):
                if len(newest_first) < n:
                    continue

                ngram_newest_first = tuple(newest_first[:n])
                ngram_chrono = tuple(reversed(ngram_newest_first))

                if contains_code is not None and contains_code not in ngram_chrono:
                    continue

                counters[n][ngram_chrono] += 1

                if len(examples[ngram_chrono]) < 5:
                    examples[ngram_chrono].append(path)

    for n in range(args.min_n, args.max_n + 1):
        print()
        print(f"== top compressed {n}-grams ==")

        for seq, cnt in counters[n].most_common(args.top):
            names = [EVENT_NAMES[x] for x in seq]
            bitmap, mask = encode_chrono_pattern(seq)

            print(
                f"{cnt:6d}  "
                f"{' -> '.join(names):50s}  "
                f"Pattern(0x{bitmap:08X}, 0x{mask:08X})"
            )

            for ex in examples[seq][:2]:
                print(f"        ex: {ex}")


if __name__ == "__main__":
    main()