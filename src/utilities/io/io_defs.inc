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

/* Crash-safe Write-Ahead Log (WAL) over IoVtable disk ops (src/utilities/io/wal.S). */
#define WAL_MAGIC_LO          0x574D    /* "MWAL" little-endian: 0x4C41574D */
#define WAL_MAGIC_HI          0x4C41
#define WAL_HDR_SIZE          24        /* 4B magic + 4B flags + 8B seq + 4B len + 4B crc32c */
#define WAL_CRC_HDR_LEN       20        /* CRC32C covers header[0..20) || payload[0..len) */
#define WAL_MAX_PAYLOAD       65536     /* max single-record payload (matches BUFIO_MAX_CAP) */
#define WAL_MAX_LOG_BYTES_HI  0x4000    /* WAL_MAX_LOG_BYTES = 1 << 30 (1 GiB) via lsl #16 */
#define WAL_IO_MAX_RETRIES    64        /* bounded retry cap for partial disk reads/writes */
#define WAL_MAX_RECOVER_RECS  1048576   /* bounded max records per recover scan */

/* WAL record type flags (low 8 bits of header flags; bits 8..31 reserved/zero). */
#define WAL_TYPE_DATA         1
#define WAL_TYPE_CHECKPOINT   2
#define WAL_TYPE_TOMBSTONE    3

/* WAL recovery stop reasons. */
#define WAL_STOP_EOF          0         /* clean end-of-log (EOF or zero-padded tail) */
#define WAL_STOP_TEAR         1         /* torn header or truncated payload */
#define WAL_STOP_CORRUPT      2         /* bad magic/flags/len or CRC32C mismatch */
#define WAL_STOP_SEQ_GAP      3         /* sequence number discontinuity */
#define WAL_STOP_LIMIT        4         /* stopped at caller max_records limit */

/* MakoWalRecHdr: 48 bytes (decoded in-memory header). */
#define WAL_RH_MAGIC          0
#define WAL_RH_FLAGS          8
#define WAL_RH_SEQ            16
#define WAL_RH_LEN            24
#define WAL_RH_CRC            32
#define WAL_RH_RESERVED       40
#define WAL_RH_SIZE           48

/* MakoWalState: 64 bytes (writer/recovery state over IoVtable disk ops). */
#define WAL_VT                0
#define WAL_WRITE_OFF         8
#define WAL_NEXT_SEQ          16
#define WAL_MAX_BYTES         24
#define WAL_RECORDS           32
#define WAL_CHECKPOINT_SEQ    40
#define WAL_STOP_REASON       48
#define WAL_TRUNCATE_OFF      56
#define WAL_SIZE              64

/* Lock-free AArch64 LDAR/STLR SPSC ring buffer (src/utilities/io/spsc.S).
 * 192 bytes = 3 x 64-byte cache lines to eliminate producer/consumer false sharing:
 *   Line 0 (0..63):    immutable config {buf, cap, mask, flags}
 *   Line 1 (64..127):  producer-owned {tail, cached_head, produced_ops, reserved_len}
 *   Line 2 (128..191): consumer-owned {head, cached_tail, consumed_ops, peeked_len} */
#define SPSC_MAX_CAP_SHIFT    30        /* max capacity = 1 << 30 (1 GiB) */
#define SPSC_CACHELINE        64

#define SPSC_BUF              0
#define SPSC_CAP              8
#define SPSC_MASK             16
#define SPSC_FLAGS            24

#define SPSC_TAIL             64        /* monotonic write cursor (STLR prod / LDAR cons) */
#define SPSC_CACHED_HEAD      72        /* producer-private shadow of head */
#define SPSC_PRODUCED         80        /* saturating producer commit counter */
#define SPSC_RESERVED_LEN     88        /* active zero-copy write reservation length */

#define SPSC_HEAD             128       /* monotonic read cursor (STLR cons / LDAR prod) */
#define SPSC_CACHED_TAIL      136       /* consumer-private shadow of tail */
#define SPSC_CONSUMED         144       /* saturating consumer commit counter */
#define SPSC_PEEKED_LEN       152       /* active zero-copy read reservation length */

#define SPSC_SIZE             192

/* MakoSpscSpan: 32 bytes (two-segment zero-copy wrap-around slice descriptor). */
#define SPSC_SPAN_PTR0        0
#define SPSC_SPAN_LEN0        8
#define SPSC_SPAN_PTR1        16
#define SPSC_SPAN_LEN1        24
#define SPSC_SPAN_SIZE        32

#endif /* MAKO_IO_DEFS_INC */
