#!/usr/bin/python3
import os
import sys

root = sys.argv[1]

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "rb") as f:
        data = f.read()

    if not data:
        continue

    with open(path, "wb") as f:
        f.write(os.urandom(len(data)))

    os.rename(path, path + ".locked")

print("root:", root)
print("items:", os.listdir(root)[:5])
