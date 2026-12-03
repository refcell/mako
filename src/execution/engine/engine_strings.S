/* Static JSON-RPC wire string literals for src/execution/engine/{codec,server}.S.
 * Kept in a dedicated data-only object so code objects stay zero-.rodata for fast Z3 proofs. */
#include "mako/abi.inc"

SECTION_RODATA

/* Engine API V3/V4 method names. */
.p2align 3
.globl SYM(mako_xeng_s_m_caps)
SYM(mako_xeng_s_m_caps):     .ascii "engine_exchangeCapabilities"
.p2align 3
.globl SYM(mako_xeng_s_m_fcu3)
SYM(mako_xeng_s_m_fcu3):     .ascii "engine_forkchoiceUpdatedV3"
.p2align 3
.globl SYM(mako_xeng_s_m_np3)
SYM(mako_xeng_s_m_np3):      .ascii "engine_newPayloadV3"
.p2align 3
.globl SYM(mako_xeng_s_m_np4)
SYM(mako_xeng_s_m_np4):      .ascii "engine_newPayloadV4"
.p2align 3
.globl SYM(mako_xeng_s_m_gp3)
SYM(mako_xeng_s_m_gp3):      .ascii "engine_getPayloadV3"
.p2align 3
.globl SYM(mako_xeng_s_m_gp4)
SYM(mako_xeng_s_m_gp4):      .ascii "engine_getPayloadV4"

/* Capabilities response JSON array (113 bytes). */
.p2align 3
.globl SYM(mako_xeng_s_caps_res)
SYM(mako_xeng_s_caps_res):
    .ascii "[\"engine_forkchoiceUpdatedV3\",\"engine_getPayloadV3\","
    .ascii "\"engine_getPayloadV4\",\"engine_newPayloadV3\",\"engine_newPayloadV4\"]"

/* ForkchoiceState JSON keys. */
.p2align 3
.globl SYM(mako_xeng_s_k_head)
SYM(mako_xeng_s_k_head):     .ascii "headBlockHash"
.p2align 3
.globl SYM(mako_xeng_s_k_safe)
SYM(mako_xeng_s_k_safe):     .ascii "safeBlockHash"
.p2align 3
.globl SYM(mako_xeng_s_k_fin)
SYM(mako_xeng_s_k_fin):      .ascii "finalizedBlockHash"

/* PayloadAttributes JSON keys. */
.p2align 3
.globl SYM(mako_xeng_s_k_ts)
SYM(mako_xeng_s_k_ts):       .ascii "timestamp"
.p2align 3
.globl SYM(mako_xeng_s_k_rand)
SYM(mako_xeng_s_k_rand):     .ascii "prevRandao"
.p2align 3
.globl SYM(mako_xeng_s_k_sfr)
SYM(mako_xeng_s_k_sfr):      .ascii "suggestedFeeRecipient"
.p2align 3
.globl SYM(mako_xeng_s_k_wd)
SYM(mako_xeng_s_k_wd):       .ascii "withdrawals"
.p2align 3
.globl SYM(mako_xeng_s_k_pbr)
SYM(mako_xeng_s_k_pbr):      .ascii "parentBeaconBlockRoot"
.p2align 3
.globl SYM(mako_xeng_s_k_txs)
SYM(mako_xeng_s_k_txs):      .ascii "transactions"
.p2align 3
.globl SYM(mako_xeng_s_k_ntp)
SYM(mako_xeng_s_k_ntp):      .ascii "noTxPool"
.p2align 3
.globl SYM(mako_xeng_s_k_glim)
SYM(mako_xeng_s_k_glim):     .ascii "gasLimit"
.p2align 3
.globl SYM(mako_xeng_s_k_1559)
SYM(mako_xeng_s_k_1559):     .ascii "eip1559Params"
.p2align 3
.globl SYM(mako_xeng_s_k_mbf)
SYM(mako_xeng_s_k_mbf):      .ascii "minBaseFee"

/* ExecutionPayload JSON keys. */
.p2align 3
.globl SYM(mako_xeng_s_k_ph)
SYM(mako_xeng_s_k_ph):       .ascii "parentHash"
.p2align 3
.globl SYM(mako_xeng_s_k_fr)
SYM(mako_xeng_s_k_fr):       .ascii "feeRecipient"
.p2align 3
.globl SYM(mako_xeng_s_k_sr)
SYM(mako_xeng_s_k_sr):       .ascii "stateRoot"
.p2align 3
.globl SYM(mako_xeng_s_k_rr)
SYM(mako_xeng_s_k_rr):       .ascii "receiptsRoot"
.p2align 3
.globl SYM(mako_xeng_s_k_lb)
SYM(mako_xeng_s_k_lb):       .ascii "logsBloom"
.p2align 3
.globl SYM(mako_xeng_s_k_bn)
SYM(mako_xeng_s_k_bn):       .ascii "blockNumber"
.p2align 3
.globl SYM(mako_xeng_s_k_gu)
SYM(mako_xeng_s_k_gu):       .ascii "gasUsed"
.p2align 3
.globl SYM(mako_xeng_s_k_ed)
SYM(mako_xeng_s_k_ed):       .ascii "extraData"
.p2align 3
.globl SYM(mako_xeng_s_k_bf)
SYM(mako_xeng_s_k_bf):       .ascii "baseFeePerGas"
.p2align 3
.globl SYM(mako_xeng_s_k_bh)
SYM(mako_xeng_s_k_bh):       .ascii "blockHash"
.p2align 3
.globl SYM(mako_xeng_s_k_bgu)
SYM(mako_xeng_s_k_bgu):      .ascii "blobGasUsed"
.p2align 3
.globl SYM(mako_xeng_s_k_ebg)
SYM(mako_xeng_s_k_ebg):      .ascii "excessBlobGas"
.p2align 3
.globl SYM(mako_xeng_s_k_wr)
SYM(mako_xeng_s_k_wr):       .ascii "withdrawalsRoot"

/* Response JSON fragments (PayloadStatusV1, ForkchoiceUpdatedV1, GetPayloadV3/V4). */
.p2align 3
.globl SYM(mako_xeng_s_ps_open)
SYM(mako_xeng_s_ps_open):    .ascii "{\"status\":"
.p2align 3
.globl SYM(mako_xeng_s_ps_lvh)
SYM(mako_xeng_s_ps_lvh):     .ascii ",\"latestValidHash\":"
.p2align 3
.globl SYM(mako_xeng_s_ps_ve)
SYM(mako_xeng_s_ps_ve):      .ascii ",\"validationError\":"
.p2align 3
.globl SYM(mako_xeng_s_fcu_open)
SYM(mako_xeng_s_fcu_open):   .ascii "{\"payloadStatus\":"
.p2align 3
.globl SYM(mako_xeng_s_fcu_pid)
SYM(mako_xeng_s_fcu_pid):    .ascii ",\"payloadId\":"
.p2align 3
.globl SYM(mako_xeng_s_gp_open)
SYM(mako_xeng_s_gp_open):    .ascii "{\"executionPayload\":"
.p2align 3
.globl SYM(mako_xeng_s_gp_bv)
SYM(mako_xeng_s_gp_bv):      .ascii ",\"blockValue\":"
.p2align 3
.globl SYM(mako_xeng_s_gp_tail3)
SYM(mako_xeng_s_gp_tail3):
    .ascii ",\"blobsBundle\":{\"commitments\":[],\"proofs\":[],\"blobs\":[]},"
    .ascii "\"shouldOverrideBuilder\":false}"
.p2align 3
.globl SYM(mako_xeng_s_gp_tail4)
SYM(mako_xeng_s_gp_tail4):
    .ascii ",\"blobsBundle\":{\"commitments\":[],\"proofs\":[],\"blobs\":[]},"
    .ascii "\"shouldOverrideBuilder\":false,\"executionRequests\":[]}"

/* JSON-RPC Engine API error envelope fragments & messages. */
.p2align 3
.globl SYM(mako_xeng_s_err_mid)
SYM(mako_xeng_s_err_mid):    .ascii ",\"error\":{\"code\":"
.p2align 3
.globl SYM(mako_xeng_s_err_msg)
SYM(mako_xeng_s_err_msg):    .ascii ",\"message\":"
.p2align 3
.globl SYM(mako_xeng_s_err_end)
SYM(mako_xeng_s_err_end):    .ascii "}}"
.p2align 3
.globl SYM(mako_xeng_s_em_unk)
SYM(mako_xeng_s_em_unk):     .ascii "Unknown payload"
.p2align 3
.globl SYM(mako_xeng_s_em_fcu)
SYM(mako_xeng_s_em_fcu):     .ascii "Invalid forkchoice state"
.p2align 3
.globl SYM(mako_xeng_s_em_att)
SYM(mako_xeng_s_em_att):     .ascii "Invalid payload attributes"
.p2align 3
.globl SYM(mako_xeng_s_em_big)
SYM(mako_xeng_s_em_big):     .ascii "Request too large"
.p2align 3
.globl SYM(mako_xeng_s_em_frk)
SYM(mako_xeng_s_em_frk):     .ascii "Unsupported fork"

/* Validation error short reasons & HTTP error bodies. */
.p2align 3
.globl SYM(mako_xeng_s_ve_exec)
SYM(mako_xeng_s_ve_exec):    .ascii "block execution failed"
.p2align 3
.globl SYM(mako_xeng_s_ve_hash)
SYM(mako_xeng_s_ve_hash):    .ascii "block hash mismatch"
.p2align 3
.globl SYM(mako_xeng_s_ve_par)
SYM(mako_xeng_s_ve_par):     .ascii "parent block unknown"
.p2align 3
.globl SYM(mako_xeng_s_http_unauth)
SYM(mako_xeng_s_http_unauth): .ascii "{\"error\":\"unauthorized\"}"
.p2align 3
.globl SYM(mako_xeng_s_http_bad)
SYM(mako_xeng_s_http_bad):   .ascii "{\"error\":\"bad request\"}"
.p2align 3
.globl SYM(mako_xeng_s_http_mna)
SYM(mako_xeng_s_http_mna):   .ascii "{\"error\":\"method not allowed\"}"
