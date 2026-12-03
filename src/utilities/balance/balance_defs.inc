/* Account wei balance monitor layout mirroring base/base/crates/utilities/balance-monitor. */
#ifndef MAKO_BALANCE_DEFS_INC
#define MAKO_BALANCE_DEFS_INC

/* Polling interval bounds (matching BalanceMonitorLayer constants). */
#define BAL_DEFAULT_POLL_NS 12000000000
#define BAL_MIN_POLL_NS     1000000

/* Alert levels with hysteresis state machine. */
#define BAL_ALERT_UNKNOWN   0
#define BAL_ALERT_OK        1
#define BAL_ALERT_LOW       2
#define BAL_ALERT_CRITICAL  3

/* MakoBalanceMonitor layout (112 bytes, 16-byte aligned). */
#define BAL_ADDR            0   /* u8[20] + 4B zero pad */
#define BAL_WEI             24  /* u64[4] U256 little-endian balance in wei */
#define BAL_LOW_WEI         56  /* u64 low-balance warning threshold (wei) */
#define BAL_CRIT_WEI        64  /* u64 critical-balance threshold (wei <= low) */
#define BAL_HYST_WEI        72  /* u64 hysteresis recovery band (wei) */
#define BAL_POLL_NS         80  /* u64 poll interval (clamped >= BAL_MIN_POLL_NS) */
#define BAL_NEXT_POLL_NS    88  /* u64 next scheduled poll time (0 = immediate) */
#define BAL_UPDATES         96  /* u64 successful observation counter */
#define BAL_ALERT           104 /* u64 BAL_ALERT_* */
#define BAL_SIZE            112

#endif /* MAKO_BALANCE_DEFS_INC */
