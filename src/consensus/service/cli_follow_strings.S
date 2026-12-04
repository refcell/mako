/* Read-only CLI flag names and remote BlockSigner JSON-RPC string literals.
 * Isolated in a data-only object file so code files stay zero-.rodata for instant Z3 proofs.
 */
#include "mako/abi.inc"

SECTION_RODATA
.balign 8

/* Boolean CLI flags & values */
.globl SYM(mako_cfs_true)
SYM(mako_cfs_true):             .ascii "true"
.globl SYM(mako_cfs_false)
SYM(mako_cfs_false):            .ascii "false"

.globl SYM(mako_cfs_f_l1_trust)
SYM(mako_cfs_f_l1_trust):       .ascii "--l1.trust-rpc"
.globl SYM(mako_cfs_f_l2_trust)
SYM(mako_cfs_f_l2_trust):       .ascii "--l2.trust-rpc"
.globl SYM(mako_cfs_f_rpc_dis)
SYM(mako_cfs_f_rpc_dis):        .ascii "--rpc.disabled"
.globl SYM(mako_cfs_f_rpc_adm)
SYM(mako_cfs_f_rpc_adm):        .ascii "--rpc.enable-admin"
.globl SYM(mako_cfs_f_rpc_ws)
SYM(mako_cfs_f_rpc_ws):         .ascii "--rpc.ws-enabled"
.globl SYM(mako_cfs_f_rpc_dev)
SYM(mako_cfs_f_rpc_dev):        .ascii "--rpc.dev-enabled"
.globl SYM(mako_cfs_f_no_disc)
SYM(mako_cfs_f_no_disc):        .ascii "--p2p.no-discovery"

.globl SYM(mako_cfs_f_seq)
SYM(mako_cfs_f_seq):            .ascii "--sequencer"
.globl SYM(mako_cfs_f_follow)
SYM(mako_cfs_f_follow):         .ascii "--follow"
.globl SYM(mako_cfs_f_seq_stop)
SYM(mako_cfs_f_seq_stop):       .ascii "--sequencer.stopped"
.globl SYM(mako_cfs_f_seq_rec)
SYM(mako_cfs_f_seq_rec):        .ascii "--sequencer.recover"
.globl SYM(mako_cfs_f_seq_iso)
SYM(mako_cfs_f_seq_iso):        .ascii "--sequencer.isolated"
.globl SYM(mako_cfs_f_cond_bin)
SYM(mako_cfs_f_cond_bin):       .ascii "--conductor.binary-commit"

/* Numeric CLI flags (group A: L1, L2, RPC, metrics) */
.globl SYM(mako_cfs_f_l1_to)
SYM(mako_cfs_f_l1_to):          .ascii "--l1.rpc-timeout-ms"
.globl SYM(mako_cfs_f_l1_vc)
SYM(mako_cfs_f_l1_vc):          .ascii "--l1.verifier-confs"
.globl SYM(mako_cfs_f_l1_slot)
SYM(mako_cfs_f_l1_slot):        .ascii "--l1.slot-duration-override"
.globl SYM(mako_cfs_f_l2_to)
SYM(mako_cfs_f_l2_to):          .ascii "--l2.timeout"
.globl SYM(mako_cfs_f_rpc_port)
SYM(mako_cfs_f_rpc_port):       .ascii "--rpc.port"
.globl SYM(mako_cfs_f_rpc_to)
SYM(mako_cfs_f_rpc_to):         .ascii "--rpc.timeout"
.globl SYM(mako_cfs_f_rpc_conc)
SYM(mako_cfs_f_rpc_conc):       .ascii "--rpc.max-concurrent"
.globl SYM(mako_cfs_f_met_port)
SYM(mako_cfs_f_met_port):       .ascii "--metrics.port"

/* Numeric CLI flags (group B: P2P, Sequencer, Conductor, Follow) */
.globl SYM(mako_cfs_f_p2p_tcp)
SYM(mako_cfs_f_p2p_tcp):        .ascii "--p2p.listen.tcp"
.globl SYM(mako_cfs_f_p2p_udp)
SYM(mako_cfs_f_p2p_udp):        .ascii "--p2p.listen.udp"
.globl SYM(mako_cfs_f_p2p_hi)
SYM(mako_cfs_f_p2p_hi):         .ascii "--p2p.peers.hi"
.globl SYM(mako_cfs_f_p2p_md)
SYM(mako_cfs_f_p2p_md):         .ascii "--p2p.gossip.mesh.d"
.globl SYM(mako_cfs_f_seq_confs)
SYM(mako_cfs_f_seq_confs):      .ascii "--sequencer.l1-confs"
.globl SYM(mako_cfs_f_seq_to)
SYM(mako_cfs_f_seq_to):         .ascii "--sequencer.l1-rpc-timeout-ms"
.globl SYM(mako_cfs_f_seq_shad)
SYM(mako_cfs_f_seq_shad):       .ascii "--sequencer.shadow-blocks-per-cycle"
.globl SYM(mako_cfs_f_cond_to)
SYM(mako_cfs_f_cond_to):        .ascii "--conductor.rpc.timeout"
.globl SYM(mako_cfs_f_flw_dly)
SYM(mako_cfs_f_flw_dly):        .ascii "--follow.insert-delay-ms"
.globl SYM(mako_cfs_f_flw_pg)
SYM(mako_cfs_f_flw_pg):         .ascii "--follow.proof-gate-max"

/* String/URL/Hex CLI flags */
.globl SYM(mako_cfs_f_chain)
SYM(mako_cfs_f_chain):          .ascii "--chain"
.globl SYM(mako_cfs_f_l1)
SYM(mako_cfs_f_l1):             .ascii "--l1"
.globl SYM(mako_cfs_f_l2)
SYM(mako_cfs_f_l2):             .ascii "--l2"
.globl SYM(mako_cfs_f_beacon)
SYM(mako_cfs_f_beacon):         .ascii "--l1.beacon"
.globl SYM(mako_cfs_f_flw_src)
SYM(mako_cfs_f_flw_src):        .ascii "--follow.source"
.globl SYM(mako_cfs_f_cond_rpc)
SYM(mako_cfs_f_cond_rpc):       .ascii "--conductor.rpc"
.globl SYM(mako_cfs_f_safedb)
SYM(mako_cfs_f_safedb):         .ascii "--safedb.path"
.globl SYM(mako_cfs_f_jwt_hex)
SYM(mako_cfs_f_jwt_hex):        .ascii "--l2.jwt-secret-encoded"
.globl SYM(mako_cfs_f_jwt_path)
SYM(mako_cfs_f_jwt_path):       .ascii "--l2.jwt-secret"

.globl SYM(mako_cfs_f_skey)
SYM(mako_cfs_f_skey):           .ascii "--p2p.sequencer.key"
.globl SYM(mako_cfs_f_skey_p)
SYM(mako_cfs_f_skey_p):         .ascii "--p2p.sequencer.key.path"
.globl SYM(mako_cfs_f_sendp)
SYM(mako_cfs_f_sendp):          .ascii "--p2p.signer.endpoint"
.globl SYM(mako_cfs_f_saddr)
SYM(mako_cfs_f_saddr):          .ascii "--p2p.signer.address"
.globl SYM(mako_cfs_f_scert)
SYM(mako_cfs_f_scert):          .ascii "--p2p.signer.tls.cert"
.globl SYM(mako_cfs_f_stkey)
SYM(mako_cfs_f_stkey):          .ascii "--p2p.signer.tls.key"

/* Remote BlockSigner JSON-RPC request & response literals */
.globl SYM(mako_cfs_slash)
SYM(mako_cfs_slash):            .ascii "/"
.globl SYM(mako_cfs_sig_key)
SYM(mako_cfs_sig_key):          .ascii "signature"
.globl SYM(mako_cfs_bsig_p1)
SYM(mako_cfs_bsig_p1):
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
.globl SYM(mako_cfs_bsig_p2)
SYM(mako_cfs_bsig_p2):
    .ascii ",\"method\":\"opsigner_signBlockPayload\",\"params\":[{\"domain\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "\",\"chainId\":"
.globl SYM(mako_cfs_bsig_p3)
SYM(mako_cfs_bsig_p3):
    .ascii ",\"payloadHash\":\""
.globl SYM(mako_cfs_bsig_p4)
SYM(mako_cfs_bsig_p4):
    .ascii "\",\"senderAddress\":\""
.globl SYM(mako_cfs_bsig_p5)
SYM(mako_cfs_bsig_p5):
    .ascii "\"}]}"
