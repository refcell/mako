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

/* Deterministic IoVtable timer-wheel + bounded fd event loop (src/utilities/io/event_loop.S). */
#define EVL_MAX_TIMERS        32
#define EVL_MAX_FDS           32

/* MakoTimerEntry (32 bytes). */
#define EVL_TMR_ACTIVE        0
#define EVL_TMR_DEADLINE_NS   8
#define EVL_TMR_PERIOD_NS     16
#define EVL_TMR_TAG           24
#define EVL_TMR_SIZE          32

/* MakoFdEntry (24 bytes). */
#define EVL_FD_ACTIVE         0
#define EVL_FD_FD             8
#define EVL_FD_TAG            16
#define EVL_FD_SIZE           24

/* MakoEventLoop header (64 bytes). */
#define EVL_VT_PTR            0
#define EVL_KQ_FD             8
#define EVL_TIMERS_PTR        16
#define EVL_TIMERS_CAP        24
#define EVL_FDS_PTR           32
#define EVL_FDS_CAP           40
#define EVL_FIRED_TIMERS      48
#define EVL_DISPATCHED_FDS    56
#define EVL_SIZE              64

/* MakoLoopAction (24 bytes). */
#define EVL_ACT_KIND          0
#define EVL_ACT_ID            8
#define EVL_ACT_AUX           16
#define EVL_ACT_SIZE          24
#define EVL_KIND_TIMER        1
#define EVL_KIND_FD           2

/* Zero-alloc buffered stream reader/writer over IoVtable (src/utilities/io/bufio.S). */
#define BUFIO_MAX_CAP         65536
#define BUFIO_MAX_RETRIES     64

/* MakoBufReader: 48 bytes. */
#define BUFR_VT               0
#define BUFR_BUF              8
#define BUFR_CAP              16
#define BUFR_POS              24
#define BUFR_LEN              32
#define BUFR_EOF              40
#define BUFR_SIZE             48

/* MakoBufWriter: 40 bytes. */
#define BUFW_VT               0
#define BUFW_BUF              8
#define BUFW_CAP              16
#define BUFW_LEN              24
#define BUFW_WRITTEN          32
#define BUFW_SIZE             40

/* Length-prefixed binary stream framing (src/utilities/io/framed.S). */
#define FRAMED_MODE_U32BE     0     /* 4-byte big-endian u32 length prefix */
#define FRAMED_MODE_UVARINT   1     /* canonical unsigned LEB128 uvarint prefix */
#define FRAMED_DEFAULT_MAX    65536 /* matches BUFIO_MAX_CAP */
#define FRAMED_HDR_MAX        10    /* max canonical uvarint bytes */

/* MakoFrameCfg: 24 bytes. */
#define FRMC_MODE             0     /* u64: FRAMED_MODE_U32BE or FRAMED_MODE_UVARINT */
#define FRMC_MAX_FRAME        8     /* u64: 1..=BUFIO_MAX_CAP (DoS max payload cap) */
#define FRMC_MAX_RETRIES      16    /* u64: 1..=BUFIO_MAX_RETRIES */
#define FRMC_SIZE             24

/* Unix-domain socket & newline-delimited JSON-RPC IPC (src/utilities/io/ipc.S). */
#define MAKO_AF_UNIX          1
#define IPC_MAX_PATH_LEN      103   /* safe for both Darwin (104B) & Linux (108B) sun_path + NUL */
#define IPC_SOCKADDR_SIZE     112   /* 8B-aligned sockaddr_un storage */
#define IPC_DEFAULT_BACKLOG   128
#define IPC_MAX_MSG           65536 /* matches BUFIO_MAX_CAP */

/* MakoIpcConn: 112 bytes (embedded MakoBufReader + MakoBufWriter + counters). */
#define IPC_CONN_RX           0     /* MakoBufReader (48B: 0..48) */
#define IPC_CONN_TX           48    /* MakoBufWriter (40B: 48..88) */
#define IPC_CONN_MAX_MSG      88    /* u64: 1..=IPC_MAX_MSG */
#define IPC_CONN_RX_MSGS      96    /* u64: saturating received message count */
#define IPC_CONN_TX_MSGS      104   /* u64: saturating sent message count */
#define IPC_CONN_SIZE         112

#endif /* MAKO_IO_DEFS_INC */
