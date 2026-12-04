/* Data-only .rodata string literals for src/consensus/derive/providers_cache.S.
 * Kept separate so providers_cache.S stays zero-.rodata for instant Z3 symbolic execution. */
#include "mako/abi.inc"

.section __TEXT,__const
.p2align 3

.globl SYM(mako_prv_k_hash)
SYM(mako_prv_k_hash):
    .ascii  "hash"

.globl SYM(mako_prv_k_parent_hash)
SYM(mako_prv_k_parent_hash):
    .ascii  "parentHash"

.globl SYM(mako_prv_k_number)
SYM(mako_prv_k_number):
    .ascii  "number"

.globl SYM(mako_prv_k_timestamp)
SYM(mako_prv_k_timestamp):
    .ascii  "timestamp"

.globl SYM(mako_prv_k_address)
SYM(mako_prv_k_address):
    .ascii  "address"

.globl SYM(mako_prv_k_topics)
SYM(mako_prv_k_topics):
    .ascii  "topics"

.globl SYM(mako_prv_k_data)
SYM(mako_prv_k_data):
    .ascii  "data"

.globl SYM(mako_prv_k_status)
SYM(mako_prv_k_status):
    .ascii  "status"

.globl SYM(mako_prv_k_cum_gas)
SYM(mako_prv_k_cum_gas):
    .ascii  "cumulativeGasUsed"

.globl SYM(mako_prv_k_type)
SYM(mako_prv_k_type):
    .ascii  "type"

.globl SYM(mako_prv_k_logs)
SYM(mako_prv_k_logs):
    .ascii  "logs"

.globl SYM(mako_prv_k_genesis_time)
SYM(mako_prv_k_genesis_time):
    .ascii  "genesis_time"

.globl SYM(mako_prv_k_secs_per_slot)
SYM(mako_prv_k_secs_per_slot):
    .ascii  "SECONDS_PER_SLOT"
