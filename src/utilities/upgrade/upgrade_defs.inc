/* Base upgrade-readiness signal & packed protocol-version layouts (base/base upgrade-signal). */
#ifndef MAKO_UPGRADE_DEFS_INC
#define MAKO_UPGRADE_DEFS_INC

/* UpgradeSignalMode */
#define UPG_MODE_OBSERVE        0
#define UPG_MODE_STARTUP        1
#define UPG_MODE_RUNTIME_ADMIN  2

/* Readiness reason codes */
#define UPG_REASON_OK               0
#define UPG_REASON_UNSUPPORTED      1
#define UPG_REASON_MODE_INACTIVE    2
#define UPG_REASON_EMPTY_SCHEDULE   3
#define UPG_REASON_MALFORMED        4

/* MakoUpgradeSignal (48 bytes) */
#define UPG_SIG_ID              0   /* u64 upgrade id */
#define UPG_SIG_ACT_TS          8   /* u64 activation Unix seconds (0 = cleared) */
#define UPG_SIG_VER             16  /* u64[4] packed ProtocolVersions U256 */
#define UPG_SIG_SIZE            48

/* MakoUpgradeCfg (48 bytes) */
#define UPG_CFG_NODE_VER        0   /* u64[4] node packed ProtocolVersions U256 */
#define UPG_CFG_MODE            32  /* u64 UPG_MODE_* */
#define UPG_CFG_HALT_LEAD_SECS  40  /* u64 fail-closed halt lead time (seconds) */
#define UPG_CFG_SIZE            48

/* MakoUpgradeReadiness (32 bytes) */
#define UPG_RDY_READY           0   /* u64 1 if ready, 0 otherwise */
#define UPG_RDY_WOULD_HALT      8   /* u64 1 if fail-closed halt window active */
#define UPG_RDY_SUPPORTED_CNT   16  /* u64 count of scheduled supported upgrades */
#define UPG_RDY_REASON          24  /* u64 UPG_REASON_* */
#define UPG_RDY_SIZE            32

#endif /* MAKO_UPGRADE_DEFS_INC */
