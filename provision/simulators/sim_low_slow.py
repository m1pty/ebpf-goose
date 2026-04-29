#!/usr/bin/python3
import os
import sys
import time

root = sys.argv[1]
delay = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 8192:
        continue

    with open(path, "wb") as f:
        f.write(os.urandom(len(data)))

    time.sleep(delay)
