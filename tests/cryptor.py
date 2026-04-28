#!/usr/bin/env python3

#
# python3 encrypt.py /work --mode dfs
#

import os
import sys
import argparse
import random
from collections import deque
from cryptography.fernet import Fernet


def generate_key(path: str):
    key = Fernet.generate_key()
    with open(path, "wb") as f:
        f.write(key)
    return key


def load_key(path: str):
    with open(path, "rb") as f:
        return f.read()


def encrypt_file(path: str, fernet: Fernet):
    try:
        with open(path, "rb") as f:
            data = f.read()

        encrypted = fernet.encrypt(data)

        with open(path, "wb") as f:
            f.write(encrypted)

    except Exception as e:
        print(f"[!] Ошибка при шифровании {path}: {e}", file=sys.stderr)


def walk_dfs(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            yield os.path.join(dirpath, name)


def walk_bfs(root: str):
    queue = deque([root])
    while queue:
        current = queue.popleft()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        queue.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        yield entry.path
        except PermissionError:
            continue


def walk_random(root: str):
    files = []
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            files.append(os.path.join(dirpath, name))
    random.shuffle(files)
    for f in files:
        yield f


def main():
    parser = argparse.ArgumentParser(description="Шифрование директории (DFS / BFS / RANDOM)")
    parser.add_argument("directory", help="Целевая директория")
    parser.add_argument("--mode", choices=["dfs", "bfs", "random"], default="dfs",
                        help="Режим обхода директорий")
    parser.add_argument("--key", default="key.bin", help="Файл ключа шифрования")

    args = parser.parse_args()

    if not os.path.isdir(args.directory):
        print("Указанный путь не является директорией", file=sys.stderr)
        sys.exit(1)

    if os.path.exists(args.key):
        key = load_key(args.key)
    else:
        key = generate_key(args.key)

    fernet = Fernet(key)

    if args.mode == "dfs":
        walker = walk_dfs
    elif args.mode == "bfs":
        walker = walk_bfs
    else:
        walker = walk_random

    for filepath in walker(args.directory):
        encrypt_file(filepath, fernet)


if __name__ == "__main__":
    main()
