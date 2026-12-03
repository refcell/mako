/* Static JSON-RPC wire string literals for src/consensus/engine/wire.S.
 * Kept in a dedicated data-only object so code objects stay zero-.rodata for fast Z3 proofs. */
#include "mako/abi.inc"

SECTION_RODATA

/* Engine API method names. */
.p2align 3
.globl SYM(mako_eng_s_m_fcu2)
SYM(mako_eng_s_m_fcu2):     .ascii "engine_forkchoiceUpdatedV2"
.p2align 3
.globl SYM(mako_eng_s_m_fcu3)
SYM(mako_eng_s_m_fcu3):     .ascii "engine_forkchoiceUpdatedV3"
.p2align 3
.globl SYM(mako_eng_s_m_np2)
SYM(mako_eng_s_m_np2):      .ascii "engine_newPayloadV2"
.p2align 3
.globl SYM(mako_eng_s_m_np3)
SYM(mako_eng_s_m_np3):      .ascii "engine_newPayloadV3"
.p2align 3
.globl SYM(mako_eng_s_m_np4)
SYM(mako_eng_s_m_np4):      .ascii "engine_newPayloadV4"
.p2align 3
.globl SYM(mako_eng_s_m_gp2)
SYM(mako_eng_s_m_gp2):      .ascii "engine_getPayloadV2"
.p2align 3
.globl SYM(mako_eng_s_m_gp3)
SYM(mako_eng_s_m_gp3):      .ascii "engine_getPayloadV3"
.p2align 3
.globl SYM(mako_eng_s_m_gp4)
SYM(mako_eng_s_m_gp4):      .ascii "engine_getPayloadV4"

/* JSON-RPC 2.0 framing & literals. */
.p2align 3
.globl SYM(mako_eng_s_rpc_pre)
SYM(mako_eng_s_rpc_pre):    .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
.p2align 3
.globl SYM(mako_eng_s_rpc_mid)
SYM(mako_eng_s_rpc_mid):    .ascii ",\"method\":\""
.p2align 3
.globl SYM(mako_eng_s_rpc_par)
SYM(mako_eng_s_rpc_par):    .ascii "\",\"params\":["
.p2align 3
.globl SYM(mako_eng_s_rpc_end)
SYM(mako_eng_s_rpc_end):    .ascii "]}"
.p2align 3
.globl SYM(mako_eng_s_q0x)
SYM(mako_eng_s_q0x):        .ascii "\"0x"
.p2align 3
.globl SYM(mako_eng_s_null)
SYM(mako_eng_s_null):       .ascii "null"
.p2align 3
.globl SYM(mako_eng_s_true)
SYM(mako_eng_s_true):       .ascii "true"
.p2align 3
.globl SYM(mako_eng_s_false)
SYM(mako_eng_s_false):      .ascii "false"
.p2align 3
.globl SYM(mako_eng_s_c_null)
SYM(mako_eng_s_c_null):     .ascii ",null"
.p2align 3
.globl SYM(mako_eng_s_np_v3mid)
SYM(mako_eng_s_np_v3mid):   .ascii ",[],"
.p2align 3
.globl SYM(mako_eng_s_np_v4end)
SYM(mako_eng_s_np_v4end):   .ascii ",[]]}"

/* ForkchoiceState field prefixes. */
.p2align 3
.globl SYM(mako_eng_s_fcu_head)
SYM(mako_eng_s_fcu_head):   .ascii "{\"headBlockHash\":"
.p2align 3
.globl SYM(mako_eng_s_fcu_safe)
SYM(mako_eng_s_fcu_safe):   .ascii ",\"safeBlockHash\":"
.p2align 3
.globl SYM(mako_eng_s_fcu_fin)
SYM(mako_eng_s_fcu_fin):    .ascii ",\"finalizedBlockHash\":"

/* BasePayloadAttributes field prefixes. */
.p2align 3
.globl SYM(mako_eng_s_pa_ts)
SYM(mako_eng_s_pa_ts):      .ascii "{\"timestamp\":"
.p2align 3
.globl SYM(mako_eng_s_pa_rand)
SYM(mako_eng_s_pa_rand):    .ascii ",\"prevRandao\":"
.p2align 3
.globl SYM(mako_eng_s_pa_fee)
SYM(mako_eng_s_pa_fee):     .ascii ",\"suggestedFeeRecipient\":"
.p2align 3
.globl SYM(mako_eng_s_pa_wd)
SYM(mako_eng_s_pa_wd):      .ascii ",\"withdrawals\":[]"
.p2align 3
.globl SYM(mako_eng_s_pa_beac)
SYM(mako_eng_s_pa_beac):    .ascii ",\"parentBeaconBlockRoot\":"
.p2align 3
.globl SYM(mako_eng_s_pa_txs)
SYM(mako_eng_s_pa_txs):     .ascii ",\"transactions\":"
.p2align 3
.globl SYM(mako_eng_s_pa_ntp)
SYM(mako_eng_s_pa_ntp):     .ascii ",\"noTxPool\":"
.p2align 3
.globl SYM(mako_eng_s_pa_glim)
SYM(mako_eng_s_pa_glim):    .ascii ",\"gasLimit\":"
.p2align 3
.globl SYM(mako_eng_s_pa_e1559)
SYM(mako_eng_s_pa_e1559):   .ascii ",\"eip1559Params\":"
.p2align 3
.globl SYM(mako_eng_s_pa_mbf)
SYM(mako_eng_s_pa_mbf):     .ascii ",\"minBaseFee\":"

/* ExecutionPayloadV2/V3/V4 field prefixes. */
.p2align 3
.globl SYM(mako_eng_s_ep_ph)
SYM(mako_eng_s_ep_ph):      .ascii "{\"parentHash\":"
.p2align 3
.globl SYM(mako_eng_s_ep_fr)
SYM(mako_eng_s_ep_fr):      .ascii ",\"feeRecipient\":"
.p2align 3
.globl SYM(mako_eng_s_ep_sr)
SYM(mako_eng_s_ep_sr):      .ascii ",\"stateRoot\":"
.p2align 3
.globl SYM(mako_eng_s_ep_rr)
SYM(mako_eng_s_ep_rr):      .ascii ",\"receiptsRoot\":"
.p2align 3
.globl SYM(mako_eng_s_ep_lb)
SYM(mako_eng_s_ep_lb):      .ascii ",\"logsBloom\":"
.p2align 3
.globl SYM(mako_eng_s_ep_bn)
SYM(mako_eng_s_ep_bn):      .ascii ",\"blockNumber\":"
.p2align 3
.globl SYM(mako_eng_s_ep_gu)
SYM(mako_eng_s_ep_gu):      .ascii ",\"gasUsed\":"
.p2align 3
.globl SYM(mako_eng_s_ep_ts)
SYM(mako_eng_s_ep_ts):      .ascii ",\"timestamp\":"
.p2align 3
.globl SYM(mako_eng_s_ep_ed)
SYM(mako_eng_s_ep_ed):      .ascii ",\"extraData\":"
.p2align 3
.globl SYM(mako_eng_s_ep_bf)
SYM(mako_eng_s_ep_bf):      .ascii ",\"baseFeePerGas\":"
.p2align 3
.globl SYM(mako_eng_s_ep_bh)
SYM(mako_eng_s_ep_bh):      .ascii ",\"blockHash\":"
.p2align 3
.globl SYM(mako_eng_s_ep_bgu)
SYM(mako_eng_s_ep_bgu):     .ascii ",\"blobGasUsed\":"
.p2align 3
.globl SYM(mako_eng_s_ep_ebg)
SYM(mako_eng_s_ep_ebg):     .ascii ",\"excessBlobGas\":"
.p2align 3
.globl SYM(mako_eng_s_ep_wr)
SYM(mako_eng_s_ep_wr):      .ascii ",\"withdrawalsRoot\":"

/* Parser keys and PayloadStatusV1 status string tokens. */
.p2align 3
.globl SYM(mako_eng_s_k_status)
SYM(mako_eng_s_k_status):   .ascii "status"
.p2align 3
.globl SYM(mako_eng_s_k_lvh)
SYM(mako_eng_s_k_lvh):      .ascii "latestValidHash"
.p2align 3
.globl SYM(mako_eng_s_k_verr)
SYM(mako_eng_s_k_verr):     .ascii "validationError"
.p2align 3
.globl SYM(mako_eng_s_k_ps)
SYM(mako_eng_s_k_ps):       .ascii "payloadStatus"
.p2align 3
.globl SYM(mako_eng_s_k_pid)
SYM(mako_eng_s_k_pid):      .ascii "payloadId"
.p2align 3
.globl SYM(mako_eng_s_k_res)
SYM(mako_eng_s_k_res):      .ascii "result"
.p2align 3
.globl SYM(mako_eng_s_k_err)
SYM(mako_eng_s_k_err):      .ascii "error"
.p2align 3
.globl SYM(mako_eng_s_st_val)
SYM(mako_eng_s_st_val):     .ascii "\"VALID\""
.p2align 3
.globl SYM(mako_eng_s_st_inv)
SYM(mako_eng_s_st_inv):     .ascii "\"INVALID\""
.p2align 3
.globl SYM(mako_eng_s_st_sync)
SYM(mako_eng_s_st_sync):    .ascii "\"SYNCING\""
.p2align 3
.globl SYM(mako_eng_s_st_acc)
SYM(mako_eng_s_st_acc):     .ascii "\"ACCEPTED\""
.p2align 3
.globl SYM(mako_eng_s_st_invh)
SYM(mako_eng_s_st_invh):    .ascii "\"INVALID_BLOCK_HASH\""
