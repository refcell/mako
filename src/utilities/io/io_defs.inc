/* Canonical struct offsets for src/utilities/io (bounded ring buffer). */
#ifndef MAKO_IO_DEFS_INC
#define MAKO_IO_DEFS_INC

/* MakoRing: 32 bytes (power-of-two byte ring buffer with monotonic cursors). */
#define RING_SIZE 32
#define RING_BUF  0
#define RING_CAP  8
#define RING_HEAD 16
#define RING_TAIL 24

/* Darwin ARM64 struct kevent layout (32 bytes). */
#define MAKO_KEV_SIZE         32
#define KEV_IDENT             0
#define KEV_FILTER            8
#define KEV_FLAGS             10
#define KEV_FFLAGS            12
#define KEV_DATA              16
#define KEV_UDATA             24

/* Darwin kqueue filter/flag constants (<sys/event.h>). */
#define MAKO_EVFILT_READ      -1
#define MAKO_EVFILT_WRITE     -2
#define MAKO_EV_ADD           0x0001
#define MAKO_EV_DELETE        0x0002
#define MAKO_EV_ENABLE        0x0004
#define MAKO_EV_CLEAR         0x0020
#define MAKO_EV_ERROR         0x4000
#define MAKO_EV_EOF           0x8000

/* Darwin POSIX socket & fcntl constants (<sys/socket.h>, <fcntl.h>). */
#define MAKO_SOCK_STREAM      1
#define MAKO_SOL_SOCKET       0xffff
#define MAKO_SO_REUSEADDR     4
#define MAKO_F_GETFL          3
#define MAKO_F_SETFL          4
#define MAKO_O_NONBLOCK       4

/* OS-neutral MakoReactorEvent layout (24 bytes). */
#define MAKO_REACTOR_BATCH    16
#define REV_FD                0
#define REV_UDATA             8
#define REV_FLAGS             16
#define REV_SIZE              24
#define MAKO_EV_READY_READ    1
#define MAKO_EV_READY_WRITE   2
#define MAKO_EV_READY_EOF     4
#define MAKO_EV_READY_ERR     8

/* MakoSlabPool: 48 bytes (O(1) 64-slot bitmap slab allocator over static backing memory). */
#define SLAB_BASE             0   /* u8* backing memory */
#define SLAB_SLOT_SIZE        8   /* u64: 1 << slot_shift (8..=65536) */
#define SLAB_SLOT_SHIFT       16  /* u64: 3..=16 */
#define SLAB_CAP              24  /* u64: 1..=64 */
#define SLAB_FREE_MASK        32  /* u64: bit i == 1 iff slot i is free */
#define SLAB_IN_USE           40  /* u64: 0..=cap */
#define SLAB_SIZE             48
#define SLAB_MIN_SHIFT        3
#define SLAB_MAX_SHIFT        16
#define SLAB_MAX_CAP          64

#endif /* MAKO_IO_DEFS_INC */
