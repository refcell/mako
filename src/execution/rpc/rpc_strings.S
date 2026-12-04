/* Read-only ASCII string literals for src/execution/rpc/ (Ethereum JSON-RPC).
 * Data-only translation unit so code objects contain zero .rodata for fast Z3 verification. */
#include "mako/abi.inc"

SECTION_RODATA

/* --- JSON-RPC method names (16 methods) --- */
.globl SYM(mako_ethrpc_s_m_chain_id)
SYM(mako_ethrpc_s_m_chain_id):
    .ascii "eth_chainId"

.globl SYM(mako_ethrpc_s_m_block_num)
SYM(mako_ethrpc_s_m_block_num):
    .ascii "eth_blockNumber"

.globl SYM(mako_ethrpc_s_m_blk_by_num)
SYM(mako_ethrpc_s_m_blk_by_num):
    .ascii "eth_getBlockByNumber"

.globl SYM(mako_ethrpc_s_m_blk_by_hash)
SYM(mako_ethrpc_s_m_blk_by_hash):
    .ascii "eth_getBlockByHash"

.globl SYM(mako_ethrpc_s_m_balance)
SYM(mako_ethrpc_s_m_balance):
    .ascii "eth_getBalance"

.globl SYM(mako_ethrpc_s_m_tx_count)
SYM(mako_ethrpc_s_m_tx_count):
    .ascii "eth_getTransactionCount"

.globl SYM(mako_ethrpc_s_m_code)
SYM(mako_ethrpc_s_m_code):
    .ascii "eth_getCode"

.globl SYM(mako_ethrpc_s_m_storage)
SYM(mako_ethrpc_s_m_storage):
    .ascii "eth_getStorageAt"

.globl SYM(mako_ethrpc_s_m_call)
SYM(mako_ethrpc_s_m_call):
    .ascii "eth_call"

.globl SYM(mako_ethrpc_s_m_est_gas)
SYM(mako_ethrpc_s_m_est_gas):
    .ascii "eth_estimateGas"

.globl SYM(mako_ethrpc_s_m_send_raw)
SYM(mako_ethrpc_s_m_send_raw):
    .ascii "eth_sendRawTransaction"

.globl SYM(mako_ethrpc_s_m_receipt)
SYM(mako_ethrpc_s_m_receipt):
    .ascii "eth_getTransactionReceipt"

.globl SYM(mako_ethrpc_s_m_gas_price)
SYM(mako_ethrpc_s_m_gas_price):
    .ascii "eth_gasPrice"

.globl SYM(mako_ethrpc_s_m_max_prio)
SYM(mako_ethrpc_s_m_max_prio):
    .ascii "eth_maxPriorityFeePerGas"

.globl SYM(mako_ethrpc_s_m_client_ver)
SYM(mako_ethrpc_s_m_client_ver):
    .ascii "web3_clientVersion"

.globl SYM(mako_ethrpc_s_m_net_ver)
SYM(mako_ethrpc_s_m_net_ver):
    .ascii "net_version"

.globl SYM(mako_ethrpc_s_m_syncing)
SYM(mako_ethrpc_s_m_syncing):
    .ascii "eth_syncing"

.globl SYM(mako_ethrpc_s_m_blob_bf)
SYM(mako_ethrpc_s_m_blob_bf):
    .ascii "eth_blobBaseFee"

.globl SYM(mako_ethrpc_s_m_proto_ver)
SYM(mako_ethrpc_s_m_proto_ver):
    .ascii "eth_protocolVersion"

.globl SYM(mako_ethrpc_s_m_net_listen)
SYM(mako_ethrpc_s_m_net_listen):
    .ascii "net_listening"

.globl SYM(mako_ethrpc_s_m_blk_txc_num)
SYM(mako_ethrpc_s_m_blk_txc_num):
    .ascii "eth_getBlockTransactionCountByNumber"

.globl SYM(mako_ethrpc_s_m_blk_txc_hash)
SYM(mako_ethrpc_s_m_blk_txc_hash):
    .ascii "eth_getBlockTransactionCountByHash"

.globl SYM(mako_ethrpc_s_m_blk_rcpts)
SYM(mako_ethrpc_s_m_blk_rcpts):
    .ascii "eth_getBlockReceipts"

.globl SYM(mako_ethrpc_s_m_fee_hist)
SYM(mako_ethrpc_s_m_fee_hist):
    .ascii "eth_feeHistory"

.globl SYM(mako_ethrpc_s_m_web3_sha3)
SYM(mako_ethrpc_s_m_web3_sha3):
    .ascii "web3_sha3"

.globl SYM(mako_ethrpc_s_m_net_peers)
SYM(mako_ethrpc_s_m_net_peers):
    .ascii "net_peerCount"

.globl SYM(mako_ethrpc_s_m_get_logs)
SYM(mako_ethrpc_s_m_get_logs):
    .ascii "eth_getLogs"

.globl SYM(mako_ethrpc_s_m_get_proof)
SYM(mako_ethrpc_s_m_get_proof):
    .ascii "eth_getProof"

/* --- Block tags --- */
.globl SYM(mako_ethrpc_s_latest)
SYM(mako_ethrpc_s_latest):
    .ascii "latest"

.globl SYM(mako_ethrpc_s_earliest)
SYM(mako_ethrpc_s_earliest):
    .ascii "earliest"

.globl SYM(mako_ethrpc_s_pending)
SYM(mako_ethrpc_s_pending):
    .ascii "pending"

.globl SYM(mako_ethrpc_s_safe)
SYM(mako_ethrpc_s_safe):
    .ascii "safe"

.globl SYM(mako_ethrpc_s_finalized)
SYM(mako_ethrpc_s_finalized):
    .ascii "finalized"

/* --- CallObject field keys --- */
.globl SYM(mako_ethrpc_s_from)
SYM(mako_ethrpc_s_from):
    .ascii "from"

.globl SYM(mako_ethrpc_s_to)
SYM(mako_ethrpc_s_to):
    .ascii "to"

.globl SYM(mako_ethrpc_s_gas)
SYM(mako_ethrpc_s_gas):
    .ascii "gas"

.globl SYM(mako_ethrpc_s_gas_price)
SYM(mako_ethrpc_s_gas_price):
    .ascii "gasPrice"

.globl SYM(mako_ethrpc_s_max_fee)
SYM(mako_ethrpc_s_max_fee):
    .ascii "maxFeePerGas"

.globl SYM(mako_ethrpc_s_value)
SYM(mako_ethrpc_s_value):
    .ascii "value"

.globl SYM(mako_ethrpc_s_input)
SYM(mako_ethrpc_s_input):
    .ascii "input"

.globl SYM(mako_ethrpc_s_data)
SYM(mako_ethrpc_s_data):
    .ascii "data"

/* --- Block object JSON keys --- */
.globl SYM(mako_ethrpc_s_number)
SYM(mako_ethrpc_s_number):
    .ascii "number"

.globl SYM(mako_ethrpc_s_hash)
SYM(mako_ethrpc_s_hash):
    .ascii "hash"

.globl SYM(mako_ethrpc_s_parent_hash)
SYM(mako_ethrpc_s_parent_hash):
    .ascii "parentHash"

.globl SYM(mako_ethrpc_s_nonce)
SYM(mako_ethrpc_s_nonce):
    .ascii "nonce"

.globl SYM(mako_ethrpc_s_sha3_uncles)
SYM(mako_ethrpc_s_sha3_uncles):
    .ascii "sha3Uncles"

.globl SYM(mako_ethrpc_s_logs_bloom)
SYM(mako_ethrpc_s_logs_bloom):
    .ascii "logsBloom"

.globl SYM(mako_ethrpc_s_txs_root)
SYM(mako_ethrpc_s_txs_root):
    .ascii "transactionsRoot"

.globl SYM(mako_ethrpc_s_state_root)
SYM(mako_ethrpc_s_state_root):
    .ascii "stateRoot"

.globl SYM(mako_ethrpc_s_rcpts_root)
SYM(mako_ethrpc_s_rcpts_root):
    .ascii "receiptsRoot"

.globl SYM(mako_ethrpc_s_miner)
SYM(mako_ethrpc_s_miner):
    .ascii "miner"

.globl SYM(mako_ethrpc_s_difficulty)
SYM(mako_ethrpc_s_difficulty):
    .ascii "difficulty"

.globl SYM(mako_ethrpc_s_extra_data)
SYM(mako_ethrpc_s_extra_data):
    .ascii "extraData"

.globl SYM(mako_ethrpc_s_size)
SYM(mako_ethrpc_s_size):
    .ascii "size"

.globl SYM(mako_ethrpc_s_gas_limit)
SYM(mako_ethrpc_s_gas_limit):
    .ascii "gasLimit"

.globl SYM(mako_ethrpc_s_gas_used)
SYM(mako_ethrpc_s_gas_used):
    .ascii "gasUsed"

.globl SYM(mako_ethrpc_s_timestamp)
SYM(mako_ethrpc_s_timestamp):
    .ascii "timestamp"

.globl SYM(mako_ethrpc_s_base_fee)
SYM(mako_ethrpc_s_base_fee):
    .ascii "baseFeePerGas"

.globl SYM(mako_ethrpc_s_wd_root)
SYM(mako_ethrpc_s_wd_root):
    .ascii "withdrawalsRoot"

.globl SYM(mako_ethrpc_s_blob_gas)
SYM(mako_ethrpc_s_blob_gas):
    .ascii "blobGasUsed"

.globl SYM(mako_ethrpc_s_excess_blob)
SYM(mako_ethrpc_s_excess_blob):
    .ascii "excessBlobGas"

.globl SYM(mako_ethrpc_s_beacon_root)
SYM(mako_ethrpc_s_beacon_root):
    .ascii "parentBeaconBlockRoot"

.globl SYM(mako_ethrpc_s_mix_hash)
SYM(mako_ethrpc_s_mix_hash):
    .ascii "mixHash"

.globl SYM(mako_ethrpc_s_blk_tail)
SYM(mako_ethrpc_s_blk_tail):
    .ascii ",\"uncles\":[],\"withdrawals\":[],\"transactions\":["

/* --- Receipt object JSON keys --- */
.globl SYM(mako_ethrpc_s_tx_hash)
SYM(mako_ethrpc_s_tx_hash):
    .ascii "transactionHash"

.globl SYM(mako_ethrpc_s_tx_index)
SYM(mako_ethrpc_s_tx_index):
    .ascii "transactionIndex"

.globl SYM(mako_ethrpc_s_blk_hash)
SYM(mako_ethrpc_s_blk_hash):
    .ascii "blockHash"

.globl SYM(mako_ethrpc_s_blk_num)
SYM(mako_ethrpc_s_blk_num):
    .ascii "blockNumber"

.globl SYM(mako_ethrpc_s_cum_gas)
SYM(mako_ethrpc_s_cum_gas):
    .ascii "cumulativeGasUsed"

.globl SYM(mako_ethrpc_s_eff_gas)
SYM(mako_ethrpc_s_eff_gas):
    .ascii "effectiveGasPrice"

.globl SYM(mako_ethrpc_s_contract)
SYM(mako_ethrpc_s_contract):
    .ascii "contractAddress"

.globl SYM(mako_ethrpc_s_logs_empty)
SYM(mako_ethrpc_s_logs_empty):
    .ascii ",\"logs\":[]"

.globl SYM(mako_ethrpc_s_type)
SYM(mako_ethrpc_s_type):
    .ascii "type"

.globl SYM(mako_ethrpc_s_status)
SYM(mako_ethrpc_s_status):
    .ascii "status"

/* --- Miscellaneous JSON & client literals --- */
.globl SYM(mako_ethrpc_s_null)
SYM(mako_ethrpc_s_null):
    .ascii "null"

.globl SYM(mako_ethrpc_s_client_str)
SYM(mako_ethrpc_s_client_str):
    .ascii "\"mako/v0.5.0/arm64\""

.globl SYM(mako_ethrpc_s_err_revert)
SYM(mako_ethrpc_s_err_revert):
    .ascii "execution reverted"

.globl SYM(mako_ethrpc_s_err_tx)
SYM(mako_ethrpc_s_err_tx):
    .ascii "invalid transaction"

.globl SYM(mako_ethrpc_s_err_pool)
SYM(mako_ethrpc_s_err_pool):
    .ascii "txpool rejected transaction"

.globl SYM(mako_ethrpc_s_zero_qty)
SYM(mako_ethrpc_s_zero_qty):
    .ascii "\"0x0\""

.globl SYM(mako_ethrpc_s_empty_hex)
SYM(mako_ethrpc_s_empty_hex):
    .ascii "\"0x\""

.globl SYM(mako_ethrpc_s_http_bad)
SYM(mako_ethrpc_s_http_bad):
    .ascii "{\"error\":\"bad request\"}"

.globl SYM(mako_ethrpc_s_http_mna)
SYM(mako_ethrpc_s_http_mna):
    .ascii "{\"error\":\"method not allowed\"}"

/* --- Extended RPC & eth_feeHistory literals --- */
.globl SYM(mako_ethrpc_s_false)
SYM(mako_ethrpc_s_false):
    .ascii "false"

.globl SYM(mako_ethrpc_s_true)
SYM(mako_ethrpc_s_true):
    .ascii "true"

.globl SYM(mako_ethrpc_s_one_qty)
SYM(mako_ethrpc_s_one_qty):
    .ascii "\"0x1\""

.globl SYM(mako_ethrpc_s_proto_hex)
SYM(mako_ethrpc_s_proto_hex):
    .ascii "\"0x44\""

.globl SYM(mako_ethrpc_s_fh_oldest)
SYM(mako_ethrpc_s_fh_oldest):
    .ascii "{\"oldestBlock\":"

.globl SYM(mako_ethrpc_s_fh_bf)
SYM(mako_ethrpc_s_fh_bf):
    .ascii ",\"baseFeePerGas\":["

.globl SYM(mako_ethrpc_s_fh_ratio)
SYM(mako_ethrpc_s_fh_ratio):
    .ascii "],\"gasUsedRatio\":["

.globl SYM(mako_ethrpc_s_fh_blob_bf)
SYM(mako_ethrpc_s_fh_blob_bf):
    .ascii "],\"baseFeePerBlobGas\":["

.globl SYM(mako_ethrpc_s_fh_blob_r)
SYM(mako_ethrpc_s_fh_blob_r):
    .ascii "],\"blobGasUsedRatio\":["

.globl SYM(mako_ethrpc_s_fh_reward)
SYM(mako_ethrpc_s_fh_reward):
    .ascii "],\"reward\":["

.globl SYM(mako_ethrpc_s_fh_end)
SYM(mako_ethrpc_s_fh_end):
    .ascii "]}"

/* --- eth_getLogs & EIP-1186 eth_getProof JSON keys --- */
.globl SYM(mako_ethrpc_s_address)
SYM(mako_ethrpc_s_address):
    .ascii "address"

.globl SYM(mako_ethrpc_s_topics)
SYM(mako_ethrpc_s_topics):
    .ascii "topics"

.globl SYM(mako_ethrpc_s_log_index)
SYM(mako_ethrpc_s_log_index):
    .ascii "logIndex"

.globl SYM(mako_ethrpc_s_removed)
SYM(mako_ethrpc_s_removed):
    .ascii "removed"

.globl SYM(mako_ethrpc_s_acct_proof)
SYM(mako_ethrpc_s_acct_proof):
    .ascii "accountProof"

.globl SYM(mako_ethrpc_s_balance)
SYM(mako_ethrpc_s_balance):
    .ascii "balance"

.globl SYM(mako_ethrpc_s_code_hash)
SYM(mako_ethrpc_s_code_hash):
    .ascii "codeHash"

.globl SYM(mako_ethrpc_s_stor_hash)
SYM(mako_ethrpc_s_stor_hash):
    .ascii "storageHash"

.globl SYM(mako_ethrpc_s_stor_proof)
SYM(mako_ethrpc_s_stor_proof):
    .ascii "storageProof"

.globl SYM(mako_ethrpc_s_key)
SYM(mako_ethrpc_s_key):
    .ascii "key"

.globl SYM(mako_ethrpc_s_proof)
SYM(mako_ethrpc_s_proof):
    .ascii "proof"
