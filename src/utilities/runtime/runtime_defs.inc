/* Cooperative cancellation tree, virtual/IoVtable clock, deadline & interval layouts. */
#ifndef MAKO_RUNTIME_DEFS_INC
#define MAKO_RUNTIME_DEFS_INC

/* MakoCancelTree: 64-node DAG cancellation tree (80 bytes, 16-byte aligned).
 * Strict topological invariant: node 0 is root (parent[0] = 0xFF); every child id > 0 has
 * parent[id] < id, so a single forward sweep propagates cancellation to all descendants. */
#define RT_CANCEL_MAX           64
#define RT_CANCEL_NONE          0xff
#define RT_CT_COUNT             0   /* u64 number of allocated nodes in [1..64] */
#define RT_CT_CANCEL_MASK       8   /* u64 bitmask: bit i = 1 iff node i cancelled */
#define RT_CT_PARENT            16  /* u8[64] parent id for each node */
#define RT_CT_SIZE              80

/* MakoRuntimeClock (32 bytes): wraps optional IoVtable or deterministic virtual clock. */
#define RT_CLK_IO               0   /* const IoVtable * (NULL => virtual clock) */
#define RT_CLK_ORIGIN_NS        8   /* u64 monotonic origin for elapsed_ns */
#define RT_CLK_VIRTUAL_NS       16  /* u64 virtual time in ns (when io == NULL) */
#define RT_CLK_EPOCH_OFFSET_NS  24  /* u64 Unix epoch offset in ns for wall clock */
#define RT_CLK_SIZE             32

/* MakoDeadline (16 bytes): armed timeout deadline. */
#define RT_DL_EXPIRE_NS         0   /* u64 saturating expiration timestamp (ns) */
#define RT_DL_ARMED             8   /* u64 1 if armed, 0 if disarmed */
#define RT_DL_SIZE              16

/* MakoInterval (24 bytes): periodic timer with immediate first tick (matching Clock::interval). */
#define RT_IV_PERIOD_NS         0   /* u64 period in ns (clamped >= 1) */
#define RT_IV_NEXT_NS           8   /* u64 next scheduled tick timestamp (ns) */
#define RT_IV_TICKS             16  /* u64 completed ticks (0 => immediate first tick) */
#define RT_IV_SIZE              24

#endif /* MAKO_RUNTIME_DEFS_INC */
