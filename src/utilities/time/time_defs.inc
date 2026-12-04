/* Canonical constants and struct layouts for src/utilities/time/rfc3339.S. */
#ifndef MAKO_TIME_DEFS_INC
#define MAKO_TIME_DEFS_INC

/* Calendar bounds for 4-digit RFC 3339 years [1970-01-01 .. 9999-12-31]. */
#define RFC3339_MIN_YEAR      1970
#define RFC3339_MAX_YEAR      9999
#define RFC3339_MAX_DAYS      2932896        /* 9999-12-31 days since 1970-01-01 */
#define RFC3339_MAX_SEC_LO    0x417f         /* 253402300799 = 0x3A_FFF4_417F */
#define RFC3339_MAX_SEC_MID   0xfff4
#define RFC3339_MAX_SEC_HI    0x003a
#define RFC3339_NS_PER_SEC_LO 0xca00         /* 1_000_000_000 = 0x3B9A_CA00 */
#define RFC3339_NS_PER_SEC_HI 0x3b9a
#define RFC3339_SEC_PER_DAY_L 0x5180         /* 86400 = 0x1_5180 */
#define RFC3339_SEC_PER_DAY_H 0x0001
#define RFC3339_SEC_LEN       20             /* "YYYY-MM-DDTHH:MM:SSZ" */
#define RFC3339_NS_LEN        30             /* "YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ" */
#define RFC3339_HTTP_LEN      29             /* "Thu, 01 Jan 1970 00:00:00 GMT" */
#define RFC3339_MAX_PARSE_LEN 36             /* "YYYY-MM-DDTHH:MM:SS.nnnnnnnnn+HH:MM" = 35 */

/* MakoCivilTime: 64 bytes (proleptic Gregorian UTC breakdown). */
#define CIV_YEAR              0              /* u64: 1970..9999 */
#define CIV_MONTH             8              /* u64: 1..12 */
#define CIV_DAY               16             /* u64: 1..31 */
#define CIV_HOUR              24             /* u64: 0..23 */
#define CIV_MIN               32             /* u64: 0..59 */
#define CIV_SEC               40             /* u64: 0..59 */
#define CIV_NSEC              48             /* u64: 0..999_999_999 */
#define CIV_WDAY              56             /* u64: 0=Sun..6=Sat */
#define CIV_SIZE              64

#endif /* MAKO_TIME_DEFS_INC */
