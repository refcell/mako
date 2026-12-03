/* Canonical struct offsets for src/utilities/io (bounded ring buffer). */
#ifndef MAKO_IO_DEFS_INC
#define MAKO_IO_DEFS_INC

/* MakoRing: 32 bytes (power-of-two byte ring buffer with monotonic cursors). */
#define RING_SIZE 32
#define RING_BUF  0
#define RING_CAP  8
#define RING_HEAD 16
#define RING_TAIL 24

#endif /* MAKO_IO_DEFS_INC */
