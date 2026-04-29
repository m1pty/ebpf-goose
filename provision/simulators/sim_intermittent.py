#!/usr/bin/python3
import os
import sys

root = sys.argv[1]
block = 4096
period = int(sys.argv[2]) if len(sys.argv) > 2 else 3

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "r+b") as f:
        idx = 0
        while True:
            pos = f.tell()
            data = f.read(block)
            if not data:
                break

            if idx % period == 0:
                f.seek(pos)
                f.write(os.urandom(len(data)))

            idx += 1
