/* Read-only JSON & method string literals for src/consensus/rpc/safedb_watcher.S (zero code). */
#include "mako/abi.inc"

SECTION_RODATA

.globl SYM(mako_sdb_m_post_unsafe)
SYM(mako_sdb_m_post_unsafe):
    .ascii "admin_postUnsafePayload"

.globl SYM(mako_sdb_k_exec_payload)
SYM(mako_sdb_k_exec_payload):
    .ascii "executionPayload"

.globl SYM(mako_sdb_k_beacon_root)
SYM(mako_sdb_k_beacon_root):
    .ascii "parentBeaconBlockRoot"

.globl SYM(mako_sdb_k_block_hash)
SYM(mako_sdb_k_block_hash):
    .ascii "blockHash"

.globl SYM(mako_sdb_k_parent_hash)
SYM(mako_sdb_k_parent_hash):
    .ascii "parentHash"

.globl SYM(mako_sdb_k_block_num)
SYM(mako_sdb_k_block_num):
    .ascii "blockNumber"

.globl SYM(mako_sdb_k_timestamp)
SYM(mako_sdb_k_timestamp):
    .ascii "timestamp"

.globl SYM(mako_sdb_k_gas_limit)
SYM(mako_sdb_k_gas_limit):
    .ascii "gasLimit"

.globl SYM(mako_sdb_k_gas_used)
SYM(mako_sdb_k_gas_used):
    .ascii "gasUsed"

.globl SYM(mako_sdb_j_null)
SYM(mako_sdb_j_null):
    .ascii "null"
