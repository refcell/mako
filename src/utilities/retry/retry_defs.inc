/* Canonical struct offsets and constants for src/utilities/retry.
 * Mirrors base/base/crates/utilities/retry (RetryConfig + capped exponential backoff). */
#ifndef MAKO_RETRY_DEFS_INC
#define MAKO_RETRY_DEFS_INC

/* MakoRetryPolicy (48 bytes, 8-byte aligned) */
#define RETRY_OFF_MAX_ATTEMPTS   0    /* u64: max retries (UINT64_MAX = unbounded) */
#define RETRY_OFF_INIT_DELAY_NS  8    /* u64: normalized initial delay in ns (>= 1 ms) */
#define RETRY_OFF_MAX_DELAY_NS   16   /* u64: normalized max delay in ns (>= 1 ms) */
#define RETRY_OFF_CUR_DELAY_NS   24   /* u64: current base backoff delay in ns */
#define RETRY_OFF_ATTEMPT        32   /* u64: retries issued so far (saturating) */
#define RETRY_OFF_JITTER_EN      40   /* u64: 0 = deterministic base, 1 = bounded jitter */
#define RETRY_POLICY_SIZE        48

/* Canonical Base defaults (nanoseconds), matching base/base/crates/utilities/retry */
#define RETRY_MIN_DELAY_LO       0x4240   /* 1_000_000 ns = 0x000f_4240 (1 ms) */
#define RETRY_MIN_DELAY_HI       0x000f

#define RETRY_DEF_MAX_ATTEMPTS   5        /* DEFAULT_BOUNDED_MAX_ATTEMPTS */
#define RETRY_DEF_INIT_LO        0xe100   /* 100_000_000 ns = 0x05f5_e100 (100 ms) */
#define RETRY_DEF_INIT_HI        0x05f5

#define RETRY_DEF_MAX_LO         0xe400   /* 10_000_000_000 ns = 0x0002_540b_e400 (10 s) */
#define RETRY_DEF_MAX_MID        0x540b
#define RETRY_DEF_MAX_HI         0x0002

#endif /* MAKO_RETRY_DEFS_INC */
