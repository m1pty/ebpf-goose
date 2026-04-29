import ctypes
from .constants import *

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

# required kill-process mask
REQ_THRESH_MASK = (
    (1 << EventType.OPEN)  |
    (1 << EventType.READ)  |
    (1 << EventType.WRITE) |
    (1 << EventType.RENAME)
)

# eBPF-structure
class Config(ctypes.Structure):
    _fields_ = [
        ('thresholds', ctypes.c_uint16 * EVENT_TYPES),
        ('reset_period_ns', ctypes.c_uint64),
        ('min_severity', ctypes.c_uint8),
    ]

# event patterns
class Pattern(ctypes.Structure):
    _fields_ = [
        ('bitmap', ctypes.c_uint32),
        ('bitmask', ctypes.c_uint32),
    ]

# event flags (?)
class Flags(ctypes.Structure):
    _fields_ = [
        ('severity', ctypes.c_uint8),
        ('pattern_id', ctypes.c_uint8),
        ('thresholds_crossed', ctypes.c_uint16),
        ('events_seen', ctypes.c_uint16),
    ]

# event
class Event(ctypes.Structure):
    _fields_ = [
        ('ts', ctypes.c_uint64),
        ('pid', ctypes.c_uint32),
        ('type', ctypes.c_uint),
        ('flags', Flags),
        ('event_bitmap', ctypes.c_uint32),
        ('filename', ctypes.c_char * FILENAME_SIZE),
        ('comm', ctypes.c_char * TASK_COMM_LEN),
    ]

LOW_SLOW_WEIGHTS = {
    EventType.OPEN: 1,
    EventType.READ: 2,
    EventType.WRITE: 3,
    EventType.RENAME: 4,
    EventType.DELETE: 4,
    EventType.ENCRYPT: 5,
    EventType.GETRAND: 3,
    EventType.SCAN: 1,
}