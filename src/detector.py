#!/usr/bin/python3

import os
import sys
import time
import ctypes
import csv
import json
import argparse
import subprocess
from typing import List, Tuple, Optional

from bcc import BPF

# 12 event types (0..11)
EVENT_TYPES = 12
class EventType:
    OPEN    = 0
    CREATE  = 1
    DELETE  = 2
    READ    = 3
    WRITE   = 4
    RENAME  = 5
    MMAP    = 6
    CHMOD   = 7
    ENCRYPT = 8
    GETRAND = 9
    LSEEK   = 10
    SCAN    = 11


class Config(ctypes.Structure):
    _fields_ = [
        ('thresholds', ctypes.c_uint16 * EVENT_TYPES),
        ('reset_period_ns', ctypes.c_uint64),
        ('min_severity', ctypes.c_uint8),
    ]


def update_config(b: BPF):
    thresholds = ctypes.c_uint16 * EVENT_TYPES

    vals = [0] * EVENT_TYPES
    vals[0]  = 50    # OPEN
    vals[1]  = 25    # CREATE
    vals[2]  = 25    # DELETE
    vals[3]  = 50    # READ
    vals[4]  = 50    # WRITE
    vals[5]  = 25    # RENAME
    vals[6]  = 50    # MMAP
    vals[7]  = 0     # CHMOD
    vals[8]  = 50    # ENCRYPT
    vals[9]  = 0     # GETRAND
    vals[10] = 200   # LSEEK  (по умолчанию высокий порог, чтобы не давать FP)
    vals[11] = 50    # SCAN   (getdents64; обычно высокочастотен при обходе дерева)

    b['config'][ctypes.c_int(0)] = Config(thresholds(*vals), 10_000_000_000, 0)


class Pattern(ctypes.Structure):
    _fields_ = [
        ('bitmap', ctypes.c_uint32),
        ('bitmask', ctypes.c_uint32),
    ]

BITS_PER_EVENT = 4
EVENT_MASK = (1 << BITS_PER_EVENT) - 1

def encode_pattern(seq):
    bitmap = 0
    bitmask = 0
    for ev in seq:
        bitmap = (bitmap << BITS_PER_EVENT) | ev
        bitmask = (bitmask << BITS_PER_EVENT) | EVENT_MASK
    return Pattern(bitmap, bitmask)


def update_patterns(b: BPF):
    values = [
        # 1) READ, WRITE, WRITE, RENAME
        Pattern(0x00003445, 0x0000FFFF),

        # 2) ENCRYPT, ENCRYPT, DELETE
        Pattern(0x00000882, 0x00000FFF),

        # 3) OPEN, READ, WRITE, OPEN, READ, WRITE
        Pattern(0x00034034, 0x00FFFFFF),

        # 4) READ, READ, WRITE, RENAME
        Pattern(0x00003345, 0x0000FFFF),

        # 5) CREATE, CREATE, WRITE, ENCRYPT
        Pattern(0x00001148, 0x0000FFFF),

        # 6) WRITE, WRITE, WRITE, RENAME
        Pattern(0x00004445, 0x0000FFFF),

        # 7) OPEN, SCAN, SCAN, CREATE
        Pattern(0x00000BB1, 0x0000FFFF),
    ]

    patterns = b['patterns']
    for k, v in enumerate(values):
        patterns[ctypes.c_int(k)] = v


class Flags(ctypes.Structure):
    _fields_ = [
        ('severity', ctypes.c_uint8),
        ('pattern_id', ctypes.c_uint8),
        ('thresholds_crossed', ctypes.c_uint16),  # 12 бит (0..11)
    ]


FILENAME_SIZE = 64
TASK_COMM_LEN = 16


class Event(ctypes.Structure):
    _fields_ = [
        ('ts', ctypes.c_uint64),
        ('pid', ctypes.c_uint32),
        ('type', ctypes.c_uint),
        ('flags', Flags),
        ('filename', ctypes.c_char * FILENAME_SIZE),
        ('comm', ctypes.c_char * TASK_COMM_LEN),
    ]


_EVENT_TYPE_NAMES = [
    "Open", "Crea", "Del", "Read", "Write", "Ren", "Mmap", "Chmod", "Enc", "Rand",
    "Lseek", "Scan"
]


def decode_type(t: ctypes.c_uint) -> str:
    v = int(t)
    return _EVENT_TYPE_NAMES[v] if 0 <= v < len(_EVENT_TYPE_NAMES) else "UNK"


def decode_severity(s: ctypes.c_uint8) -> str:
    name = {0: "OK", 1: "MIN", 2: "MAJ"}
    return name.get(int(s), "UNK")


def decode_pattern(p: ctypes.c_uint8) -> str:
    v = int(p)
    return "P%d" % v if v > 0 else "-"


def decode_thresholds(mask: int) -> str:
    # 12 бит — покажем буквами, по порядку типов:
    # O C D R W N M H E G L S
    letters = ["O", "C", "D", "R", "W", "N", "M", "H", "E", "G", "L", "S"]
    out = []
    v = int(mask)
    for i in range(EVENT_TYPES):
        out.append(letters[i] if (v & (1 << i)) else "-")
    return "".join(out)


def unpack_thresholds(mask: int):
    v = int(mask)
    return [1 if (v & (1 << k)) else 0 for k in range(EVENT_TYPES)]


def find_lib(lib: str) -> Optional[str]:
    for path in ['/usr/lib/', '/opt']:
        for root, _, files in os.walk(path):
            if lib in files:
                return os.path.join(root, lib)
    return None


def runas_root() -> bool:
    return os.getuid() == 0


# ----------------------------- Decoy integration -----------------------------

def load_decoy_config(config_path: str) -> Tuple[str, str]:
    """
    Ожидается JSON:
      { "ATTR_KEY": "trusted.<...>", "ATTR_VALUE": "<...>" }
    """
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    key = cfg.get("ATTR_KEY", "")
    val = cfg.get("ATTR_VALUE", "")

    if not isinstance(key, str) or not isinstance(val, str) or not key or not val:
        raise ValueError("Invalid config.json: ATTR_KEY/ATTR_VALUE missing or not strings")

    return key, val


def call_decoy_placer(decoy_placer_path: str, config_path: str, roots: List[str]) -> None:
    """
    Запускает decoy_placer и автоматически "нажимает Enter",
    чтобы пройти интерактивный этап (getchar()).
    """
    cmd = [decoy_placer_path, "--config", config_path, *roots]

    print("[*] Running decoy_placer:", " ".join(cmd))

    try:
        subprocess.run(cmd, input=b"\n", check=True)
    except FileNotFoundError as e:
        raise RuntimeError(f"decoy_placer not found: {decoy_placer_path}") from e
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"decoy_placer failed with exit code {e.returncode}") from e


def scan_decoys_by_xattr(roots: List[str], attr_key: str, attr_value: str) -> Tuple[List[str], List[str]]:
    """
    Возвращает (decoy_files, decoy_dirs) по факту наличия xattr key=value.
    """
    decoy_files: List[str] = []
    decoy_dirs: List[str] = []

    seen = set()

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            try:
                if dirpath not in seen:
                    try:
                        v = os.getxattr(dirpath, attr_key)
                        if v.decode("utf-8", errors="ignore") == attr_value:
                            decoy_dirs.append(dirpath)
                            seen.add(dirpath)
                    except OSError:
                        pass

                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    if p in seen:
                        continue
                    try:
                        v = os.getxattr(p, attr_key)
                        if v.decode("utf-8", errors="ignore") == attr_value:
                            try:
                                if os.path.isdir(p):
                                    decoy_dirs.append(p)
                                else:
                                    decoy_files.append(p)
                            except OSError:
                                decoy_files.append(p)
                            seen.add(p)
                    except OSError:
                        pass

            except (PermissionError, FileNotFoundError):
                continue

    decoy_files.sort()
    decoy_dirs.sort()
    return decoy_files, decoy_dirs


def save_decoy_list(path: str, decoy_files: List[str], decoy_dirs: List[str]) -> None:
    """
    Формат: одна строка = "file:<path>" или "directory:<path>"
    """
    with open(path, "w", encoding="utf-8") as f:
        for d in decoy_dirs:
            f.write(f"directory:{d}\n")
        for p in decoy_files:
            f.write(f"file:{p}\n")


# ----------------------------- Events output -----------------------------

def save_data(writer: csv.writer, event: Event):
    writer.writerow([
        event.ts,
        event.pid,
        event.type,
        event.flags.severity,
        event.flags.pattern_id,
        *unpack_thresholds(event.flags.thresholds_crossed),
        event.filename.decode('utf-8', errors='replace')
    ])


def make_print_event(writer: csv.writer):
    def _print_event(_ctx, data, _size):
        event = ctypes.cast(data, ctypes.POINTER(Event)).contents
        print("%-6d %-6d %-16s %-5s %-4s %-5s %-12s %-64s" % (
            int(event.ts / 1e6),
            event.pid,
            event.comm.decode('utf-8', errors='replace'),
            decode_type(event.type),
            decode_severity(event.flags.severity),
            decode_pattern(event.flags.pattern_id),
            decode_thresholds(event.flags.thresholds_crossed),
            event.filename.decode('utf-8', errors='replace')
        ))
        save_data(writer, event)
    return _print_event


# ----------------------------- Main -----------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="eBPF ransomware detector with optional decoy generation step"
    )

    p.add_argument(
        "--bpf", default="bpf.c",
        help="Path to BPF C source (default: bpf.c)"
    )

    p.add_argument(
        "--log", default="log.csv",
        help="CSV log path (default: log.csv)"
    )

    # Decoy integration
    p.add_argument(
        "--generate-decoys", action="store_true",
        help="Run decoy_placer before starting detector"
    )
    p.add_argument(
        "--decoy-placer", default="./decoy_placer",
        help="Path to decoy_placer binary (default: ./decoy_placer)"
    )
    p.add_argument(
        "--decoy-config", default="/etc/decoy_placer/decoy_config.json",
        help="Config JSON for decoy_placer and for xattr scan (default: /etc/decoy_placer/decoy_config.json)"
    )
    p.add_argument(
        "--decoy-list-out", default="decoys.list",
        help="Where to save detected decoy objects list (default: decoys.list)"
    )

    p.add_argument(
        "roots", nargs="+",
        help="Root directories to protect/scan (passed to decoy_placer as well)"
    )

    return p.parse_args()


def bpf_attach_wrapper(b: BPF, pathname: str, sym: str, fn_name: str):
    try:
        b.attach_uprobe(name=pathname, sym=sym, fn_name=fn_name)
        return 0
    except:
        return 1


def main():
    if not runas_root():
        print("You must run this program as root or with sudo.")
        sys.exit(1)

    args = parse_args()

    if args.generate_decoys:
        call_decoy_placer(args.decoy_placer, args.decoy_config, args.roots)

    try:
        attr_key, attr_value = load_decoy_config(args.decoy_config)
    except Exception as e:
        print(f"[!] Failed to load decoy config '{args.decoy_config}': {e}")
        sys.exit(1)

    decoy_files, decoy_dirs = scan_decoys_by_xattr(args.roots, attr_key, attr_value)
    save_decoy_list(args.decoy_list_out, decoy_files, decoy_dirs)

    print(f"[*] Decoy config: {args.decoy_config}")
    print(f"[*] ATTR_KEY={attr_key}")
    print(f"[*] ATTR_VALUE={attr_value}")
    print(f"[*] Decoys found: dirs={len(decoy_dirs)} files={len(decoy_files)}")
    print(f"[*] Decoy list saved to: {args.decoy_list_out}")

    decoy_files_set = set(decoy_files)
    decoy_dirs_set = set(decoy_dirs)
    _ = (decoy_files_set, decoy_dirs_set)

    b = BPF(src_file=args.bpf, cflags=["-Wno-macro-redefined"], debug=0xA)
    update_config(b)
    update_patterns(b)

    crypto_hooks_openssl = {
        "EVP_EncryptInit_ex":   "trace_encrypt1",
        "EVP_CipherInit_ex":    "trace_encrypt1",
        "EVP_SealInit":         "trace_encrypt2",
        "EVP_EncryptUpdate":    "trace_encrypt_update",
        "EVP_EncryptFinal_ex":  "trace_encrypt_final",
        "EVP_DigestInit_ex":    "trace_digest_init",
        "AES_encrypt":          "trace_aes_encrypt",
        "AES_cbc_encrypt":      "trace_aes_cbc_encrypt",
        "AES_ctr128_encrypt":   "trace_aes_ctr_encrypt"
    }

    for lib in ['libcrypto.so.1.1', 'libcrypto.so.3']:
        if (pathname := find_lib(lib)):
            print(f"[*] FOUND openssl in {pathname}")
            for key, val in crypto_hooks_openssl.items():
                res = bpf_attach_wrapper(b, pathname, sym=key, fn_name=val)
                if res == 0:
                    print(f"[>] loaded uprobe for '{key}' as '{val}'")

    crypto_hooks_gcry = {
        "gcry_cipher_encrypt":  "trace_gcry_cipher_encrypt",
        "gcry_cipher_setkey":   "trace_gcry_cipher_setkey"
    }

    for lib in ['libgcrypt.so.20', 'libgcrypt.so.11', 'libgcrypt.so']:
        if (pathname := find_lib(lib)):
            print(f"[*] FOUND gcry in {pathname}")
            for key, val in crypto_hooks_gcry.items():
                res = bpf_attach_wrapper(b, pathname, sym=key, fn_name=val)
                if res == 0:
                    print(f"[>] loaded uprobe for '{key}' as '{val}'")

    time.sleep(1)

    with open(args.log, 'w', encoding='UTF8', newline='') as f:
        writer = csv.writer(f)

        writer.writerow([
            "TS", "PID", "TYPE", "FLAG", "PATTERN",

            "OPEN", "CREATE", "DELETE", "READ", "WRITE",
            "RENAME", "MMAP", "CHMOD", "ENCRYPT", "GETRAND",
            "LSEEK", "SCAN",

            "FILENAME"
        ])

        b['events'].open_ring_buffer(make_print_event(writer))

        print("[*] Printing events..., CTRL+C to exit...")
        print("%-6s %-6s %-16s %-5s %-4s %-5s %-12s %-64s" %
              ("TS", "PID", "COMM", "TYPE", "FLAG", "PATT", "THRESHOLDS", "FILENAME"))

        try:
            while True:
                b.ring_buffer_consume()
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[*] Stopped.")
            return


if __name__ == '__main__':
    main()
