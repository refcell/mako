/* Pure-data CLI strings and static zero-heap CLI arena for mako (zero executable code). */
#include "mako/abi.inc"
#include "runtime.inc"

SECTION_RODATA

.globl SYM(mako_cli_s_version)
SYM(mako_cli_s_version):
    .ascii "mako 0.5.0 (aarch64-asm, 100% Z3-verified Base L2 stack, 200ms blocks)\n"

.globl SYM(mako_cli_s_help)
SYM(mako_cli_s_help):
    .ascii "Usage: mako <command> [flags]\n"
    .ascii "\n"
    .ascii "Commands:\n"
    .ascii "  node       Run Base L2 execution client (eth_* RPC + Engine V3/V4, 200ms)\n"
    .ascii "  consensus  Run Base L2 consensus client (validator or 200ms sequencer)\n"
    .ascii "  batcher    Run Base L2 channel/blob batch submitter\n"
    .ascii "  proof      Verify Base L2 fault-proof OutputV0 anchor\n"
    .ascii "  replay     Replay Base mainnet blocks offline\n"
    .ascii "  --dev-l1   Start local devnet L1 JSON-RPC harness (chain 900, port 18545)\n"
    .ascii "  version    Print version\n"
    .ascii "  help       Print this help\n"

.globl SYM(mako_cli_s_dev_l1)
SYM(mako_cli_s_dev_l1):
    .ascii "--dev-l1"

.globl SYM(mako_cli_s_err_usage)
SYM(mako_cli_s_err_usage):
    .ascii "error: invalid command or flag (run 'mako help')\n"

.globl SYM(mako_cli_s_err_cfg)
SYM(mako_cli_s_err_cfg):
    .ascii "error: invalid node configuration\n"

.globl SYM(mako_cli_s_probe_http)
SYM(mako_cli_s_probe_http):
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 47\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\"}"

/* Logfmt message & key literals. */
.globl SYM(mako_cli_s_msg_start)
SYM(mako_cli_s_msg_start):     .ascii "mako.start"
.globl SYM(mako_cli_s_msg_ready)
SYM(mako_cli_s_msg_ready):     .ascii "mako.ready"
.globl SYM(mako_cli_s_k_cmd)
SYM(mako_cli_s_k_cmd):         .ascii "cmd"
.globl SYM(mako_cli_s_k_chain)
SYM(mako_cli_s_k_chain):       .ascii "chain_id"
.globl SYM(mako_cli_s_k_http)
SYM(mako_cli_s_k_http):        .ascii "http_port"
.globl SYM(mako_cli_s_k_auth)
SYM(mako_cli_s_k_auth):        .ascii "authrpc_port"
.globl SYM(mako_cli_s_k_bms)
SYM(mako_cli_s_k_bms):         .ascii "block_ms"
.globl SYM(mako_cli_s_k_sms)
SYM(mako_cli_s_k_sms):         .ascii "seal_ms"
.globl SYM(mako_cli_s_k_gas)
SYM(mako_cli_s_k_gas):         .ascii "gas_limit"
.globl SYM(mako_cli_s_k_gen)
SYM(mako_cli_s_k_gen):         .ascii "l2_genesis"
.globl SYM(mako_cli_s_k_out)
SYM(mako_cli_s_k_out):         .ascii "output_v0"
.globl SYM(mako_cli_s_sub_node)
SYM(mako_cli_s_sub_node):      .ascii "node"
.globl SYM(mako_cli_s_sub_devl1)
SYM(mako_cli_s_sub_devl1):     .ascii "dev-l1"
.globl SYM(mako_cli_s_sub_cons)
SYM(mako_cli_s_sub_cons):      .ascii "consensus"
.globl SYM(mako_cli_s_sub_batch)
SYM(mako_cli_s_sub_batch):     .ascii "batcher"
.globl SYM(mako_cli_s_sub_proof)
SYM(mako_cli_s_sub_proof):     .ascii "proof"
.globl SYM(mako_cli_s_sub_replay)
SYM(mako_cli_s_sub_replay):    .ascii "replay"

SECTION_BSS
.p2align 4
.globl SYM(mako_node_cli_arena)
SYM(mako_node_cli_arena):
    .skip CAR_SIZE
