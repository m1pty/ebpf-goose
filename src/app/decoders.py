import ctypes
from app.constants import *

def decode_type(t: ctypes.c_uint) -> str:
    v = int(t)
    return EVENT_TYPE_NAMES[v] if 0 <= v < len(EVENT_TYPE_NAMES) else "UNK"


def decode_severity(s: ctypes.c_uint8) -> str:
    name = {0: "OK", 1: "MIN", 2: "MAJ"}
    return name.get(int(s), "UNK")


def decode_pattern(p: ctypes.c_uint8) -> str:
    v = int(p)
    return "P%d" % v if v > 0 else "-"


def decode_thresholds(mask: int) -> str:
    letters = ["O", "C", "D", "R", "W", "N", "M", "H", "E", "G", "L", "S"]
    out = []
    v = int(mask)
    for i in range(EVENT_TYPES):
        out.append(letters[i] if (v & (1 << i)) else "-")
    return "".join(out)


def unpack_thresholds(mask: int):
    v = int(mask)
    return [1 if (v & (1 << k)) else 0 for k in range(EVENT_TYPES)]


# newest on the left
def decode_bitmap(bitmap: int) -> str:
    v = int(bitmap)
    if v == 0xFFFFFFFF:
        return "-"
    evs = []
    for i in range(BITMAP_EVENTS):
        t = (v >> (i * BITS_PER_EVENT)) & EVENT_MASK
        if t == 0xF:
            break
        if 0 <= t < len(EVENT_TYPE_NAMES):
            evs.append(EVENT_TYPE_NAMES[t])
        else:
            evs.append(f"T{t}")
    return ",".join(evs) if evs else "-"