/*  DISCLAIMER
    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE. */

#pragma once

#include <uapi/linux/types.h>

typedef enum event_type {
    T_OPEN      =  0,
    T_CREATE    =  1,
    T_DELETE    =  2,
    T_READ      =  3,
    T_WRITE     =  4,
    T_RENAME    =  5,
    T_MMAP_FILE =  6,
    T_CHMOD     =  7,
    T_ENCRYPT   =  8,
    T_GETRAND   =  9,
    T_LSEEK     = 10,
    T_SCAN      = 11,

    EVENT_TYPES,
} event_type_t;

// severity levels
#define S_NORMAL    0
#define S_MINOR     1
#define S_MAJOR     2

typedef u8 severity_t;

typedef struct event_flags {
    severity_t severity;       // event severity
    u8 pattern_id;             // id of the pattern matched
    u16 thresholds_crossed;    // bitmap of event_type counters that crossed configured threshold
    u16 events_seen;           // bitmap of event_type values observed for this pid+file window
} event_flags_t;

#define TASK_COMM_LEN   64
#define FILENAME_SIZE   256

typedef u64 time_t;
typedef u32 bitmap_t;
typedef u16 counts_t;

typedef struct event {
    time_t ts;
    u32 pid;
    event_type_t type;
    event_flags_t flags;
    bitmap_t event_bitmap;

    char filename[FILENAME_SIZE];
    char comm[TASK_COMM_LEN];
} event_t;

// bitmap params
#define BITMAP_INIT     0xFFFFFFFF
#define BITS_PER_EVENT  4
#define BITMAP_EVENTS   8

typedef struct event_pattern {
    bitmap_t bitmap;
    bitmap_t bitmask;
} event_pattern_t;

#define MAX_PATTERNS    16

typedef struct pidstat {
    time_t last_reset_ts;
    bitmap_t event_bitmap;
    counts_t event_counts[EVENT_TYPES];
    u16 events_seen;
    counts_t pattern_counts;
} pidstat_t;

typedef struct config {
    counts_t   thresholds[EVENT_TYPES];
    time_t     reset_period_ns;
    severity_t min_severity;
} config_t;
