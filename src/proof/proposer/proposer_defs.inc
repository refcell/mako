/* L2 output-root proposer struct layouts and status constants. */
#ifndef MAKO_PROOF_PROPOSER_DEFS_INC
#define MAKO_PROOF_PROPOSER_DEFS_INC

/* MakoProposal (64 bytes, cache-line aligned):
 *  [0..31]  output_root[32]
 *  [32]     l2_block_number (u64)
 *  [40]     timestamp (u64)
 *  [48]     status (0=PENDING, 1=SUBMITTED, 2=FINALIZED, 3=CHALLENGED)
 *  [56]     reserved */
#define PROP_SIZE         64
#define PROP_OUTPUT_ROOT  0
#define PROP_L2_BLOCK     32
#define PROP_TIMESTAMP    40
#define PROP_STATUS       48

#define PROP_ST_PENDING    0
#define PROP_ST_SUBMITTED  1
#define PROP_ST_FINALIZED  2
#define PROP_ST_CHALLENGED 3

/* MakoGameAtIndex (64 bytes, power-of-2 stride for scanner/DST arrays):
 *  [0..7]   game_type (u64, canonical u32)
 *  [8..15]  timestamp (u64)
 *  [16..35] proxy[20]
 *  [36..39] pad0
 *  [40..47] l2_block (u64)
 *  [48..55] flags (u64 bitmask, see ANCHOR_FLG_*)
 *  [56..63] bond_wei (u64) */
#define DGF_GAME_SIZE       64
#define DGF_GAME_TYPE       0
#define DGF_GAME_TIMESTAMP  8
#define DGF_GAME_PROXY      16
#define DGF_GAME_L2_BLOCK   40
#define DGF_GAME_FLAGS      48
#define DGF_GAME_BOND       56

/* MakoAnchorState (64 bytes):
 *  [0..31]  root[32]
 *  [32..39] l2_block (u64)
 *  [40..59] anchor_game[20]
 *  [60..63] pad0 */
#define ANCHOR_SIZE         64
#define ANCHOR_ROOT         0
#define ANCHOR_L2_BLOCK     32
#define ANCHOR_GAME_ADDR    40

/* AnchorPreflight + resolution bit flags (base-proof-contracts parity). */
#define ANCHOR_FLG_BLACKLISTED   1
#define ANCHOR_FLG_RETIRED       2
#define ANCHOR_FLG_RESPECTED     4
#define ANCHOR_FLG_PAUSED        8
#define ANCHOR_FLG_FINALIZED     16
#define ANCHOR_FLG_DEFENDER_WINS 32

/* Anchor preflight action verdicts. */
#define ANCHOR_ACT_ELIGIBLE         0
#define ANCHOR_ACT_PERM_INELIGIBLE  1
#define ANCHOR_ACT_RETRY_PAUSED     2
#define ANCHOR_ACT_STALE_OR_UNREADY 3


/* AggregateVerifier proof-envelope discriminators & sizes (base-proof-primitives). */
#define AV_PROOF_TYPE_TEE         0
#define AV_PROOF_TYPE_ZK          1
#define AV_ECDSA_SIG_LEN          65
#define AV_TEE_INIT_PROOF_LEN     130   /* 1 + 32 + 32 + 65 */
#define AV_TEE_DISPUTE_LEN        66    /* 1 + 65 */
#define AV_MAX_ZK_PROOF_LEN       1024

/* TEEProverRegistry single-address query selectors. */
#define AV_REG_IS_VALID_SIGNER    0     /* isValidSigner(address) */
#define AV_REG_IS_REG_SIGNER      1     /* isRegisteredSigner(address) */
#define AV_REG_SIGNER_IMG_HASH    2     /* signerImageHash(address) */
#define AV_REG_DEREGISTER_SIGNER  3     /* deregisterSigner(address) */

/* IAggregateVerifier custom revert classification codes. */
#define AV_ERR_UNKNOWN            0
#define AV_ERR_INVALID_PROOF      1     /* 0x09bde339 */
#define AV_ERR_NULLIFIED          2     /* 0xbcf3e864 */
#define AV_ERR_ALREADY_PROVEN     3     /* 0x7141297a */
#define AV_ERR_INVALID_SIGNER     4     /* 0xbf18af43 */
#define AV_ERR_L1_ORIGIN_TOO_OLD  5     /* 0x0f0b8f81 */
#define AV_ERR_ROOT_SAME          6     /* 0xbbcafae6 */
#define AV_ERR_ROOT_MISMATCH      7     /* 0xf33fa6cf */
#define AV_ERR_BAD_INDEX          8     /* 0xa6c661fd */
#define AV_ERR_BAD_PROOF_TYPE     9     /* 0x69ed70ab */
#define AV_ERR_MISSING_PROOF      10    /* 0x25822d38 */
#define AV_ERR_INVALID_PROPOSER   11    /* 0x77f1708f */
#define AV_ERR_ALREADY_RESOLVED   12    /* 0xf1a94581 */
#define AV_ERR_NOT_PROPER_GAME    13    /* 0x7c3e4fdb */
#define AV_ERR_INVALID_PARENT     14    /* 0x346119f7 */

/* MakoIntervalCfg (64 bytes): Denim fork-aware cadence config.
 *  [0]  denim_block (u64)        activation L2 block for fast cadence
 *  [8]  slow_block_iv (u64)      pre-Denim BLOCK_INTERVAL (>0)
 *  [16] slow_inter_iv (u64)      pre-Denim INTERMEDIATE_BLOCK_INTERVAL (>0)
 *  [24] fast_block_iv (u64)      post-Denim BLOCK_INTERVAL (>0)
 *  [32] fast_inter_iv (u64)      post-Denim INTERMEDIATE_BLOCK_INTERVAL (>0)
 *  [40] finalized_head (u64)     latest finalized L2 block
 *  [48] max_pending (u64)        max in-flight targets (clamped <= 16)
 *  [56] reserved */
#define PIV_SIZE                  64
#define PIV_DENIM_BLOCK           0
#define PIV_SLOW_BLOCK_IV         8
#define PIV_SLOW_INTER_IV         16
#define PIV_FAST_BLOCK_IV         24
#define PIV_FAST_INTER_IV         32
#define PIV_FINALIZED_HEAD        40
#define PIV_MAX_PENDING           48
#define PIV_MAX_QUEUE_CAP         16

/* MakoProofTarget (32 bytes, power-of-2 stride <<5):
 *  [0]  start_block (u64)
 *  [8]  target_block (u64)
 *  [16] block_interval (u64)
 *  [24] inter_interval (u64) */
#define PTGT_SIZE                 32
#define PTGT_START_BLOCK          0
#define PTGT_TARGET_BLOCK         8
#define PTGT_BLOCK_IV             16
#define PTGT_INTER_IV             24

/* MakoRecoveryCache (64 bytes): ProofRecoveryCache parity.
 *  [0]  valid (u64: 0=empty, 1=populated)
 *  [8]  game_count (u64)
 *  [16] tip_block (u64)
 *  [24] anchor_block (u64)
 *  [32..51] parent_addr[20]
 *  [52..63] reserved */
#define PRC_SIZE                  64
#define PRC_VALID                 0
#define PRC_GAME_COUNT            8
#define PRC_TIP_BLOCK             16
#define PRC_ANCHOR_BLOCK          24
#define PRC_PARENT_ADDR           32

/* Recovery cache decision codes (proof_recovery.rs). */
#define PRC_ACT_USE_CACHED        0
#define PRC_ACT_RESUME_WALK       1
#define PRC_ACT_RESET_TO_ANCHOR   2

/* KnownRevert submission classification (base-proof-submission classifier.rs). */
#define SUBM_REV_RETRYABLE        0
#define SUBM_REV_GAME_EXISTS      1     /* 0x014f6fe5 */
#define SUBM_REV_ALREADY_PROVEN   2     /* 0x7141297a */
#define SUBM_REV_L1_ORIGIN_OLD    3     /* 0x0f0b8f81 */
#define SUBM_REV_INVALID_PARENT   4     /* 0x346119f7 */
#define SUBM_REV_INVALID_SIGNER   5     /* 0xbf18af43 */
#define SUBM_REV_INVALID_PROOF    6     /* 0x09bde339 */

/* Submission pipeline action directives. */
#define SUBM_ACT_RETRY            0
#define SUBM_ACT_ADVANCE          1
#define SUBM_ACT_REPROVE          2
#define SUBM_ACT_RECOVER          3
#define SUBM_ACT_ABORT            4

/* MakoTeeAttestMeta (64 bytes): NitroValidator M-02 + SignerManager freshness metadata.
 *  [0]  timestamp_ms (u64)      attestation Unix timestamp in milliseconds (>0)
 *  [8]  module_id_len (u64)     enclave module_id byte length (1..256)
 *  [16] cabundle_count (u64)    cert count in cabundle (2..32: root + >=1 CA)
 *  [24] pcr_count (u64)         PCR count (1..32)
 *  [32] leaf_cert_len (u64)     leaf DER certificate byte length (1..1024)
 *  [40] pubkey_len (u64)        public_key byte length (must be 65)
 *  [48] userdata_len (u64)      optional user_data length (<=512)
 *  [56] nonce_len (u64)         optional nonce length (<=512) */
#define TEE_META_SIZE             64
#define TEE_META_TS_MS            0
#define TEE_META_MOD_LEN          8
#define TEE_META_CA_CNT           16
#define TEE_META_PCR_CNT          24
#define TEE_META_LEAF_LEN         32
#define TEE_META_PUB_LEN          40
#define TEE_META_UDATA_LEN        48
#define TEE_META_NONCE_LEN        56

#define TEE_PCR_LEN               48
#define TEE_PUBKEY_LEN            65
#define TEE_MIN_JOURNAL_LEN       196
#define TEE_MAX_JOURNAL_LEN       4096
#define TEE_MAX_DER_LEN           2048

/* AggregateVerifier TEE + ZK dual-proof decision verdicts. */
#define AV_DUAL_VERIFIED          0     /* both valid and roots match */
#define AV_DUAL_DISAGREE          1     /* both valid and roots differ (equivocation!) */
#define AV_DUAL_TEE_ONLY          2     /* TEE valid, ZK pending/absent */
#define AV_DUAL_ZK_ONLY           3     /* ZK valid, TEE absent/failed */

/* SP1 PLONK receipt & worker lease constants (base-proof-submission / base-proof-worker). */
#define ZKW_SP1_PLONK_VARIANT     2
#define ZKW_SP1_MAX_VARIANT       3
#define ZKW_MIN_HB_MS             1
#define ZKW_DEF_LOCK_SECS         300
#define ZKW_MAX_ATTEMPTS_CAP      16

/* MakoZkJob (128 bytes, stride << 7): ZK/TEE prover worker job state.
 *  [0]  session_id (u64)         [8]  start_block (u64)
 *  [16] target_block (u64)       [24] status (0=QUEUED,1=RUNNING,2=SUCCEEDED,3=FAILED,4=TIMED_OUT)
 *  [32] worker_id (u64)          [40] lock_id (u64)
 *  [48] lock_expires_at (u64)    [56] hb_failures (u64)
 *  [64] attempts (u64)           [72] max_attempts (u64)
 *  [80] proof_type (u64)         [88] reserved (u64)
 *  [96..127] journal_hash[32] */
#define ZKJ_SIZE                  128
#define ZKJ_SESSION_ID            0
#define ZKJ_START_BLOCK           8
#define ZKJ_TARGET_BLOCK          16
#define ZKJ_STATUS                24
#define ZKJ_WORKER_ID             32
#define ZKJ_LOCK_ID               40
#define ZKJ_LOCK_EXP              48
#define ZKJ_HB_FAILURES           56
#define ZKJ_ATTEMPTS              64
#define ZKJ_MAX_ATTEMPTS          72
#define ZKJ_PROOF_TYPE            80
#define ZKJ_JOURNAL_HASH          96

#define ZKJ_ST_QUEUED             0
#define ZKJ_ST_RUNNING            1
#define ZKJ_ST_SUCCEEDED          2
#define ZKJ_ST_FAILED             3
#define ZKJ_ST_TIMED_OUT          4

/* MakoZkTxSubmit (64 bytes): EIP-1559 fee-bumping L1 proof transaction submitter.
 *  [0]  nonce (u64)              [8]  max_fee (u64)
 *  [16] prio_fee (u64)           [24] submit_ts (u64)
 *  [32] resubmits (u64)          [40] max_resubmits (u64)
 *  [48] status (0=IDLE,1=PENDING,2=CONFIRMED,3=REVERTED,4=EXHAUSTED)
 *  [56] last_action (u64: SUBM_ACT_*) */
#define ZKT_SIZE                  64
#define ZKT_NONCE                 0
#define ZKT_MAX_FEE               8
#define ZKT_PRIO_FEE              16
#define ZKT_SUBMIT_TS             24
#define ZKT_RESUBMITS             32
#define ZKT_MAX_RESUBMITS         40
#define ZKT_STATUS                48
#define ZKT_LAST_ACTION           56

#define ZKT_ST_IDLE               0
#define ZKT_ST_PENDING            1
#define ZKT_ST_CONFIRMED          2
#define ZKT_ST_REVERTED           3
#define ZKT_ST_EXHAUSTED          4

/* --- Phase 9: Nitro TEE Registrar (CBOR/COSE_Sign1, CRL, SignerReconciler) --- */
#define CBOR_MAJ_UINT             0
#define CBOR_MAJ_NINT             1
#define CBOR_MAJ_BSTR             2
#define CBOR_MAJ_TSTR             3
#define CBOR_MAJ_ARR              4
#define CBOR_MAJ_MAP              5
#define CBOR_MAJ_TAG              6
#define CBOR_MAJ_SIMPLE           7

#define COSE_TAG_SIGN1            0xd2
#define COSE_ARR4                 0x84
#define CBOR_EMPTY_BSTR           0x40
#define CBOR_EMPTY_MAP            0xa0
#define P384_SIG_LEN              96
#define COSE_TBS_HDR_LEN          18
#define REG_MAX_HOST_LEN          256
#define REG_MAX_CERTS             8
#define REG_MAX_SLOTS             32

/* MakoCborHead (32 bytes):
 *  [0]  major (u64: 0..7)
 *  [8]  val (u64)
 *  [16] hdr_len (u64: 1/2/3/5/9)
 *  [24] indefinite (u64: 0 or 1) */
#define CBH_SIZE                  32
#define CBH_MAJOR                 0
#define CBH_VAL                   8
#define CBH_HDR_LEN               16
#define CBH_INDEF                 24

/* MakoCoseSign1 (64 bytes):
 *  [0]  prot_off (u64)
 *  [8]  prot_end (u64)
 *  [16] pay_tlv_off (u64)
 *  [24] pay_data_off (u64)
 *  [32] pay_data_len (u64)
 *  [40] sig_data_off (u64)
 *  [48] tbs_len (u64)
 *  [56] flags (u64: bit0=had_d2_tag) */
#define CS1_SIZE                  64
#define CS1_PROT_OFF              0
#define CS1_PROT_END              8
#define CS1_PAY_TLV_OFF           16
#define CS1_PAY_DATA_OFF          24
#define CS1_PAY_DATA_LEN          32
#define CS1_SIG_DATA_OFF          40
#define CS1_TBS_LEN               48
#define CS1_FLAGS                 56

/* CRL verification status & MakoRegCertEntry (64 bytes, stride <<6) */
#define REG_CRL_CLEAN             0
#define REG_CRL_REVOKED           1
#define REG_CRL_ERR_HOST          2
#define REG_CRL_ERR_FETCH         3

#define RCERT_SIZE                64
#define RCERT_REV_ID              0
#define RCERT_KIND                32
#define RCERT_CRL_STATUS          40
#define RCERT_EXP_TS              48
#define RCERT_FLAGS               56

/* SignerReconciler observation states, actions, and MakoRegSlot (64B, <<6) */
#define REG_OBS_RESOLVED          0
#define REG_OBS_UNREACHABLE       1
#define REG_OBS_FAILED            2
#define REG_OBS_NO_ATTEST         3

#define REG_ACT_KEEP              0
#define REG_ACT_REGISTER          1
#define REG_ACT_DEREGISTER        2
#define REG_ACT_GRACE_HOLD        3
#define REG_ACT_DEFER_UNRESOLVED  4

#define RSLOT_SIZE                64
#define RSLOT_SIGNER              0
#define RSLOT_INSTANCE_ID         24
#define RSLOT_ONCHAIN_REG         32
#define RSLOT_OBS_STATE           40
#define RSLOT_GRACE_AGE           48
#define RSLOT_ACTION              56

/* --- Phase 10: Proposer Dispatcher, Collector, & DisputeGameFactory CWIA --- */
#define DGF_SEL_CREATE_INITDATA   0x1011f377
#define DGF_SEL_GAMES             0x5f0150cb
#define DGF_SEL_GAME_IMPLS        0x1b685b9e
#define COL_MAX_INTERMEDIATE      32
#define COL_MAX_EXTRA_LEN         1076
#define COL_MAX_INIT_LEN          512
#define COL_MAX_INFLIGHT          32
#define SUBM_REV_ROOT_MISMATCH    7

#define DISP_ACT_ACCEPT           0
#define DISP_ACT_RESET_RETRY      1
#define DISP_ACT_BACKOFF          2

#define COL_POLL_WAIT             0
#define COL_POLL_READY            1
#define COL_POLL_DELETE_RETRY     2

#define COL_SUB_ADVANCE           0
#define COL_SUB_IDLE              1
#define COL_SUB_RESTART_KEEP      2
#define COL_SUB_RESTART_DEL_ONE   3
#define COL_SUB_RESTART_DEL_SIGNER 4

/* MakoPropWindow (64 bytes): */
#define PW_SIZE                   64
#define PW_ANCHOR_L2              0
#define PW_SUBMITTED_L2           8
#define PW_DISPATCHED_L2          16
#define PW_MAX_LAG                24
#define PW_MAX_INFLIGHT           32
#define PW_INFLIGHT_COUNT         40
#define PW_RESTARTS               48
#define PW_FLAGS                  56

/* --- Phase 11: AWS Nitro Enclave Vsock Protocol & Host Enclave Pool --- */
#define NITRO_MAX_WRITE_CHUNK     28672     /* 28 KiB linear-SKB vsock cap */
#define NITRO_MAX_USER_DATA       512       /* NSM attestation user_data cap */
#define NITRO_MAX_NONCE           512       /* NSM attestation nonce cap */
#define NITRO_MAX_FRAME_PAYLOAD   1048576   /* 1 MiB bounded frame payload */
#define NITRO_MAX_ENCLAVES        16

#define NITRO_REQ_PROVE           0
#define NITRO_REQ_SIGNER_PUBKEY   1
#define NITRO_REQ_SIGNER_ATTEST   2

#define NITRO_RESP_PROVE          0
#define NITRO_RESP_SIGNER_PUBKEY  1
#define NITRO_RESP_SIGNER_ATTEST  2
#define NITRO_RESP_ERROR          3
#define NITRO_RESP_FAILURE        4

/* MakoNitroEnclave (128 bytes = 1 << 7): one Nitro enclave slot in host pool.
 *  [0..19]   signer[20]          [24..31]  enclave_id (u64)
 *  [32..63]  image_hash[32]      [64]      is_valid_onchain (u64: 0|1)
 *  [72]      in_flight (u64:0|1) [80]      consec_failures (u64)
 *  [88]      cooldown_until(u64) [96]      rpc_err (u64: 0|1)
 *  [104]     total_proved (u64)  [112]     last_lease_l2 (u64)
 *  [120]     flags (u64) */
#define NENC_SIZE                 128
#define NENC_SIGNER               0
#define NENC_ENCLAVE_ID           24
#define NENC_IMAGE_HASH           32
#define NENC_IS_VALID             64
#define NENC_IN_FLIGHT            72
#define NENC_CONSEC_FAIL          80
#define NENC_COOLDOWN_UNTIL       88
#define NENC_RPC_ERR              96
#define NENC_TOTAL_PROVED         104
#define NENC_LAST_LEASE_L2        112
#define NENC_FLAGS                120

/* MakoNitroPool (64 bytes = 1 << 6): host-side multi-enclave pool & health latch.
 *  [0]       enclaves (MakoNitroEnclave *)   [8]  count (u64: 1..16)
 *  [16]      health_latched (u64: 0|1)       [24] has_pending_hash (u64: 0|1)
 *  [32..63]  pending_image_hash[32] */
#define NPOOL_SIZE                64
#define NPOOL_ENCLAVES            0
#define NPOOL_COUNT               8
#define NPOOL_HEALTH_LATCHED      16
#define NPOOL_HAS_PENDING         24
#define NPOOL_PENDING_HASH        32

/* --- Phase 11: Proposer Admin RPC, PerChainConfig, AnchorUpdater & AttemptReporter --- */
#define ADM_METH_START            1
#define ADM_METH_STOP             2
#define ADM_METH_RUNNING          3
#define ADM_RESP_NULL             0
#define ADM_RESP_BOOL             1
#define ADM_RESP_ERROR            2

/* MakoAdminState (64 bytes = 1 << 6): proposer admin control state. */
#define ADM_SIZE                  64
#define ADM_RUNNING               0
#define ADM_START_COUNT           8
#define ADM_STOP_COUNT            16
#define ADM_LAST_CHANGE_TS        24
#define ADM_LOCKED                32
#define ADM_REQ_COUNT             40
#define ADM_ERR_COUNT             48
#define ADM_FLAGS                 56

/* PerChainConfig (256 bytes = 1 << 8; binary wire = 212 bytes). */
#define PCC_BINARY_SIZE           212
#define PCC_SIZE                  256
#define PCC_CHAIN_ID              0
#define PCC_L1_NUM                8
#define PCC_L2_NUM                16
#define PCC_L2_TIME               24
#define PCC_GAS_LIMIT             32
#define PCC_BLOCK_TIME            40
#define PCC_L1_HASH               48
#define PCC_L2_HASH               80
#define PCC_SCALAR                112
#define PCC_OVERHEAD              144
#define PCC_BATCHER_ADDR          176
#define PCC_DEPOSIT_ADDR          196
#define PCC_SYSCFG_ADDR           216

/* AnchorUpdater cache & step actions (MakoAnchorCache = 128 bytes = 1 << 7). */
#define ANC_ACT_WAIT              0
#define ANC_ACT_SUBMIT            1
#define ANC_ACT_SKIP              2
#define ANC_ACT_INVALIDATE        3
#define ANC_PRE_BLACKLISTED       1
#define ANC_PRE_RETIRED           2
#define ANC_PRE_PAUSED            4
#define ANC_PRE_RESPECTED         8
#define ANC_SIZE                  128
#define ANC_HAS_CACHED            0
#define ANC_L2_BLOCK              8
#define ANC_ROOT                  16
#define ANC_ANCHOR_GAME           48
#define ANC_NEXT_GAME             68
#define ANC_UPDATED_TOTAL         88
#define ANC_SKIPPED_TOTAL         96
#define ANC_ERROR_TOTAL           104
#define ANC_LAST_L2_SET           112
#define ANC_FLAGS                 120

/* AttemptReporter counters (MakoAttemptCounters = 64 bytes = 1 << 6). */
#define AREP_ACT_WAIT             0
#define AREP_ACT_SUBMIT           1
#define AREP_ACT_REPROVE          2
#define AREP_ACT_DROP             3
#define AREP_ACT_IGNORE           4
#define AREP_DROP_RETRIES_EXH     4
#define AREP_SIZE                 64
#define AREP_TEE_OBTAINED         0
#define AREP_TEE_FALLBACK         8
#define AREP_PROOF_RETRIES        16
#define AREP_RETRIES_EXHAUSTED    24
#define AREP_SUBMIT_TOTAL         32
#define AREP_DROP_TOTAL           40
#define AREP_IGNORE_TOTAL         48
#define AREP_WAIT_TOTAL           56

/* AWS Nitro DER X.509 certificate & attestation document verifier (nitro_x509.S). */
#define DTLV_SIZE                 32
#define DTLV_TAG                  0
#define DTLV_VAL_OFF              8
#define DTLV_VAL_LEN              16
#define DTLV_TOTAL_LEN            24

#define DER_TAG_BOOLEAN           0x01
#define DER_TAG_INTEGER           0x02
#define DER_TAG_BIT_STRING        0x03
#define DER_TAG_OCTET_STRING      0x04
#define DER_TAG_OID               0x06
#define DER_TAG_UTCTIME           0x17
#define DER_TAG_GENTIME           0x18
#define DER_TAG_SEQUENCE          0x30
#define DER_TAG_CTX0              0xA0
#define DER_TAG_CTX3              0xA3

#define X509_FL_SIG_P384_SHA384   1
#define X509_FL_SPKI_EC_P384      2
#define X509_FL_HAS_BC            4
#define X509_FL_IS_CA             8
#define X509_FL_HAS_PATHLEN       16
#define X509_FL_HAS_KU            32
#define X509_FL_KU_DIGSIG         64
#define X509_FL_KU_CERTSIGN       128

#define X509_MAX_EXTS             64
#define X509_MAX_TBS_OPT          4
#define X509_P384_PUBKEY_LEN      97

#define X509_SIZE                 128
#define X509_TBS_OFF              0
#define X509_TBS_LEN              8
#define X509_ISSUER_OFF           16
#define X509_ISSUER_LEN           24
#define X509_SUBJECT_OFF          32
#define X509_SUBJECT_LEN          40
#define X509_NOT_BEFORE           48
#define X509_NOT_AFTER            56
#define X509_PUBKEY_OFF           64
#define X509_PUBKEY_LEN           72
#define X509_SIG_OFF              80
#define X509_SIG_LEN              88
#define X509_FLAGS                96
#define X509_PATH_LEN_MAX         104
#define X509_DER_PTR              112
#define X509_DER_LEN              120

/* M-02 Nitro attestation document content-validation struct (128B = 1<<7). */
#define NDOC_MAX_CABUNDLE         32
#define NDOC_MAX_CERT_LEN         1024
#define NDOC_MAX_PCRS             32
#define NDOC_MAX_PCR_IDX          31
#define NDOC_MAX_PUBKEY_LEN       1024
#define NDOC_MAX_USER_DATA        512
#define NDOC_MAX_NONCE            512

#define NDOC_SIZE                 128
#define NDOC_MODULE_ID_LEN        0
#define NDOC_TIMESTAMP_MS         8
#define NDOC_DIGEST_SHA384        16
#define NDOC_CABUNDLE_COUNT       24
#define NDOC_LEAF_CERT_LEN        32
#define NDOC_PCR_COUNT            40
#define NDOC_HAS_PUBKEY           48
#define NDOC_PUBKEY_LEN           56
#define NDOC_USER_DATA_LEN        64
#define NDOC_NONCE_LEN            72
#define NDOC_ALL_PCRS_ZERO        80
#define NDOC_MAX_PCR_INDEX        88
#define NDOC_MIN_CA_CERT_LEN      96
#define NDOC_MAX_CA_CERT_LEN      104
#define NDOC_FLAGS                112
#define NDOC_RESERVED             120

#endif /* MAKO_PROOF_PROPOSER_DEFS_INC */
