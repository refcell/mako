/* Native unit, integration, and seeded PRNG fuzz tests for ConsensusNodeConfig CLI parser,
 * local/remote BlockSigner, and FollowNode dual-EL sync controller + ActiveProofGate.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"
#include "../../testing/sim/sim_defs.inc"

SECTION_RODATA
.balign 8

/* CLI test flag strings */
L_f_chain_sep:  .ascii "--chain=base-sepolia"           /* 20 */
L_f_seq:        .ascii "--sequencer"                    /* 11 */
L_f_l1:         .ascii "--l1=http://l1:8545"            /* 19 */
L_f_l2:         .ascii "--l2=http://l2:8551"            /* 19 */
L_f_beacon:     .ascii "--l1.beacon=http://bn:5052"     /* 26 */
L_f_rpc_port:   .ascii "--rpc.port=8545"                /* 15 */
L_f_rpc_ws:     .ascii "--rpc.ws-enabled"               /* 16 */
L_f_rpc_dev:    .ascii "--rpc.dev-enabled=true"         /* 22 */
L_f_rpc_adm:    .ascii "--rpc.enable-admin=1"           /* 20 */
L_f_l1_notr:    .ascii "--l1.trust-rpc=false"           /* 20 */
L_f_p2p_tcp:    .ascii "--p2p.listen.tcp=9333"          /* 21 */
L_f_p2p_hi:     .ascii "--p2p.peers.hi=50"              /* 17 */
L_f_seq_c:      .ascii "--sequencer.l1-confs=2"         /* 22 */
L_f_seq_sh:     .ascii "--sequencer.shadow-blocks-per-cycle=10" /* 38 */
L_f_cond_rpc:   .ascii "--conductor.rpc=http://c:8547"  /* 29 */
L_f_cond_bin:   .ascii "--conductor.binary-commit=true" /* 30 */
L_f_safedb:     .ascii "--safedb.path=/var/safedb"      /* 25 */
L_f_jwt_hex:
    .ascii "--l2.jwt-secret-encoded=0x"
    .ascii "1111111111111111111111111111111111111111111111111111111111111111" /* 90 */
L_f_skey_hex:
    .ascii "--p2p.sequencer.key=0x"
    .ascii "2222222222222222222222222222222222222222222222222222222222222222" /* 86 */

/* Conflict / edge-case flags */
L_f_seq_iso:    .ascii "--sequencer.isolated"           /* 20 */
L_f_seq_rec:    .ascii "--sequencer.recover"            /* 19 */
L_f_sendp:      .ascii "--p2p.signer.endpoint=https://s:8545" /* 36 */
L_f_saddr:
    .ascii "--p2p.signer.address=0x"
    .ascii "7E5F4552091A69125d5DfCb7b8C2659029395Bdf"   /* 63 */
L_f_scert:      .ascii "--p2p.signer.tls.cert=/tls/c.pem" /* 32 */
L_f_stkey:      .ascii "--p2p.signer.tls.key=/tls/k.pem"  /* 31 */
L_f_follow:     .ascii "--follow"                       /* 8 */
L_f_flw_src:    .ascii "--follow.source=http://el:8545" /* 30 */
L_f_flw_dly:    .ascii "--follow.insert-delay-ms=50"    /* 27 */
L_f_flw_pg:     .ascii "--follow.proof-gate-max=16"     /* 26 */
L_f_bad_port:   .ascii "--rpc.port=70000"               /* 16 */
L_f_bad_shad:   .ascii "--sequencer.shadow-blocks-per-cycle=1001" /* 40 */
L_f_unknown:    .ascii "--not-a-real-flag=1"            /* 19 */

/* BlockSigner test vectors: privkey = 1 -> addr = 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf */
.balign 8
L_priv1:
    .quad 0, 0, 0, 0x0100000000000000                   /* BE 32B scalar = 1 */
L_k1:
    .quad 0, 0, 0, 0x0700000000000000                   /* BE 32B nonce = 7 */
L_addr1:
    .byte 0x7e, 0x5f, 0x45, 0x52, 0x09, 0x1a, 0x69, 0x12
    .byte 0x5d, 0x5d, 0xfc, 0xb7, 0xb8, 0xc2, 0x65, 0x90
    .byte 0x29, 0x39, 0x5b, 0xdf
L_addr2:
    .byte 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04
    .byte 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    .byte 0x0d, 0x0e, 0x0f, 0x10
.balign 8
L_plhash:
    .quad 0x1122334455667788, 0x99aabbccddeeff00
    .quad 0x0123456789abcdef, 0xfedcba9876543210
L_rem_host:
    .ascii "signer.local:8545"                          /* 17 */

/* HTTP 200 valid remote signer response (r=1, s=2, v=27=0x1b -> normalized to 0) */
L_http_sig_ok:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 182\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"signature\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000001"
    .ascii "0000000000000000000000000000000000000000000000000000000000000002"
    .ascii "1b\"}}"
#define CF_HTTP_OK_LEN  222

/* HTTP 200 high-S invalid remote signer response (s = n-1 > n/2) */
L_http_sig_his:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 182\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"signature\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000001"
    .ascii "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
    .ascii "1b\"}}"
#define CF_HTTP_HIS_LEN 222

/* HTTP 500 response */
L_http_500:
    .ascii "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
#define CF_HTTP_500_LEN 57

.bss
.balign 16
g_cf_cfg:       .space CNCFG_SIZE
g_cf_argv:      .space 512
g_cf_lens:      .space 512
g_cf_bsig:      .space BSIG_SIZE
g_cf_tx:        .space 1024
g_cf_rx:        .space 1024
g_cf_mock_ctx:  .space 64
g_cf_mock_io:   .space IO_VT_SIZE
g_cf_flwn:      .space FLWN_SIZE
g_cf_eng:       .space ENG_SIZE
g_cf_rcfg:      .space RCFG_SIZE
g_cf_l1c:       .space L1C_SIZE
g_cf_l2c:       .space L2C_SIZE
g_cf_world:     .space SIMW_SIZE
g_cf_simn:      .space SIMN_SIZE
g_cf_simq:      .space (SIMM_SIZE * 16)
g_cf_simio:     .space SIMIO_SIZE
g_cf_prng:      .space 32

.text

/* Mock IoVtable callbacks for remote BlockSigner tests.
 * ctx[0]=now_ns, ctx[8]=resp_ptr, ctx[16]=resp_len, ctx[24]=send_cnt, ctx[32]=last_send_len */
cf_mock_clock:
    ldr     x0, [x0, #0]
    ret

cf_mock_send:
    ldr     x4, [x0, #24]
    add     x4, x4, #1
    str     x4, [x0, #24]
    str     x3, [x0, #32]
    mov     x0, x3
    ret

cf_mock_recv:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ldr     x1, [x0, #8]
    ldr     x19, [x0, #16]
    cmp     x19, x3
    b.hi    .Lcmr_err
    mov     x0, x2
    mov     x2, x19
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    b       .Lcmr_ret
.Lcmr_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lcmr_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: make deterministic L2BlockInfo at x0 for block_num=x1, l1_num=x2, l1_salt=x3. */
cf_make_l2_blk:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #L2BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x4, #0x4200
    orr     x5, x4, x20
    str     x5, [x19, #L2BINFO_HASH]
    cbz     x20, .Lcml_par0
    sub     x6, x20, #1
    orr     x6, x4, x6
    str     x6, [x19, #L2BINFO_PARENT_HASH]
.Lcml_par0:
    str     x20, [x19, #L2BINFO_NUMBER]
    mov     x7, #1000
    add     x7, x7, x20, lsl #1
    str     x7, [x19, #L2BINFO_TIMESTAMP]
    movz    x8, #0x1100
    orr     x8, x8, x21
    eor     x8, x8, x22
    str     x8, [x19, #L2BINFO_L1_HASH]
    str     x21, [x19, #L2BINFO_L1_NUMBER]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: ConsensusNodeConfig CLI parser, defaults, & every cross-flag conflict rule. */
FN_BEGIN mako_test_ccfg_cli_parse_validate
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, g_cf_cfg)
    ADD_PAGEOFF(x19, g_cf_cfg)
    ADR_PAGE(x20, g_cf_argv)
    ADD_PAGEOFF(x20, g_cf_argv)
    ADR_PAGE(x21, g_cf_lens)
    ADD_PAGEOFF(x21, g_cf_lens)

    /* 1. Default config validates cleanly */
    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x19, #CNCFG_CHAIN_ID]
    movz    x2, #8453
    cmp     x1, x2
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_RPC_PORT]
    movz    x2, #9545
    cmp     x1, x2
    b.ne    .Lt1_fail

    /* 2. Full valid sequencer argv with 19 flags */
    ADR_PAGE(x0, L_f_chain_sep)
    ADD_PAGEOFF(x0, L_f_chain_sep)
    str     x0, [x20, #0]
    mov     x1, #20
    str     x1, [x21, #0]
    ADR_PAGE(x0, L_f_seq)
    ADD_PAGEOFF(x0, L_f_seq)
    str     x0, [x20, #8]
    mov     x1, #11
    str     x1, [x21, #8]
    ADR_PAGE(x0, L_f_l1)
    ADD_PAGEOFF(x0, L_f_l1)
    str     x0, [x20, #16]
    mov     x1, #19
    str     x1, [x21, #16]
    ADR_PAGE(x0, L_f_l2)
    ADD_PAGEOFF(x0, L_f_l2)
    str     x0, [x20, #24]
    mov     x1, #19
    str     x1, [x21, #24]
    ADR_PAGE(x0, L_f_beacon)
    ADD_PAGEOFF(x0, L_f_beacon)
    str     x0, [x20, #32]
    mov     x1, #26
    str     x1, [x21, #32]
    ADR_PAGE(x0, L_f_rpc_port)
    ADD_PAGEOFF(x0, L_f_rpc_port)
    str     x0, [x20, #40]
    mov     x1, #15
    str     x1, [x21, #40]
    ADR_PAGE(x0, L_f_rpc_ws)
    ADD_PAGEOFF(x0, L_f_rpc_ws)
    str     x0, [x20, #48]
    mov     x1, #16
    str     x1, [x21, #48]
    ADR_PAGE(x0, L_f_rpc_dev)
    ADD_PAGEOFF(x0, L_f_rpc_dev)
    str     x0, [x20, #56]
    mov     x1, #22
    str     x1, [x21, #56]
    ADR_PAGE(x0, L_f_rpc_adm)
    ADD_PAGEOFF(x0, L_f_rpc_adm)
    str     x0, [x20, #64]
    mov     x1, #20
    str     x1, [x21, #64]
    ADR_PAGE(x0, L_f_l1_notr)
    ADD_PAGEOFF(x0, L_f_l1_notr)
    str     x0, [x20, #72]
    mov     x1, #20
    str     x1, [x21, #72]
    ADR_PAGE(x0, L_f_p2p_tcp)
    ADD_PAGEOFF(x0, L_f_p2p_tcp)
    str     x0, [x20, #80]
    mov     x1, #21
    str     x1, [x21, #80]
    ADR_PAGE(x0, L_f_p2p_hi)
    ADD_PAGEOFF(x0, L_f_p2p_hi)
    str     x0, [x20, #88]
    mov     x1, #17
    str     x1, [x21, #88]
    ADR_PAGE(x0, L_f_seq_c)
    ADD_PAGEOFF(x0, L_f_seq_c)
    str     x0, [x20, #96]
    mov     x1, #22
    str     x1, [x21, #96]
    ADR_PAGE(x0, L_f_seq_sh)
    ADD_PAGEOFF(x0, L_f_seq_sh)
    str     x0, [x20, #104]
    mov     x1, #38
    str     x1, [x21, #104]
    ADR_PAGE(x0, L_f_cond_rpc)
    ADD_PAGEOFF(x0, L_f_cond_rpc)
    str     x0, [x20, #112]
    mov     x1, #29
    str     x1, [x21, #112]
    ADR_PAGE(x0, L_f_cond_bin)
    ADD_PAGEOFF(x0, L_f_cond_bin)
    str     x0, [x20, #120]
    mov     x1, #30
    str     x1, [x21, #120]
    ADR_PAGE(x0, L_f_safedb)
    ADD_PAGEOFF(x0, L_f_safedb)
    str     x0, [x20, #128]
    mov     x1, #25
    str     x1, [x21, #128]
    ADR_PAGE(x0, L_f_jwt_hex)
    ADD_PAGEOFF(x0, L_f_jwt_hex)
    str     x0, [x20, #136]
    mov     x1, #90
    str     x1, [x21, #136]
    ADR_PAGE(x0, L_f_skey_hex)
    ADD_PAGEOFF(x0, L_f_skey_hex)
    str     x0, [x20, #144]
    mov     x1, #86
    str     x1, [x21, #144]

    mov     x0, x19
    mov     x1, #19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_ccfg_parse_argv)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x19, #CNCFG_CHAIN_ID]
    movz    x2, #0x4a34                 /* 84532 = 0x14a34 */
    movk    x2, #1, lsl #16
    cmp     x1, x2
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_MODE]
    cmp     x1, #MAKO_NODE_MODE_SEQUENCER
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_RPC_PORT]
    movz    x2, #8545
    cmp     x1, x2
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_P2P_TCP_PORT]
    movz    x2, #9333
    cmp     x1, x2
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_SEQ_SHADOW_BLOCKS]
    cmp     x1, #10
    b.ne    .Lt1_fail
    ldrb    w1, [x19, #CNCFG_JWT_SECRET]
    cmp     w1, #0x11
    b.ne    .Lt1_fail
    ldrb    w1, [x19, #CNCFG_SIGNER_KEY]
    cmp     w1, #0x22
    b.ne    .Lt1_fail
    /* L1_TRUST was cleared, L2_TRUST stayed set */
    ldr     x1, [x19, #CNCFG_FLAGS]
    tst     x1, #MAKO_CNCFG_F_L1_TRUST_RPC
    b.ne    .Lt1_fail
    tst     x1, #MAKO_CNCFG_F_L2_TRUST_RPC
    b.eq    .Lt1_fail

    /* 3. Conflict: isolated + conductor => MAKO_ERR_INVALID */
    ADR_PAGE(x1, L_f_seq_iso)
    ADD_PAGEOFF(x1, L_f_seq_iso)
    mov     x0, x19
    mov     x2, #20
    bl      SYM(mako_ccfg_parse_flag)
    cbnz    x0, .Lt1_fail
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    /* 4. Conflict: local key + remote endpoint => MAKO_ERR_INVALID */
    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    ADR_PAGE(x1, L_f_skey_hex)
    ADD_PAGEOFF(x1, L_f_skey_hex)
    mov     x0, x19
    mov     x2, #86
    bl      SYM(mako_ccfg_parse_flag)
    ADR_PAGE(x1, L_f_sendp)
    ADD_PAGEOFF(x1, L_f_sendp)
    mov     x0, x19
    mov     x2, #36
    bl      SYM(mako_ccfg_parse_flag)
    ADR_PAGE(x1, L_f_saddr)
    ADD_PAGEOFF(x1, L_f_saddr)
    mov     x0, x19
    mov     x2, #63
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    /* 5. Valid remote signer with paired mTLS cert + key */
    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    ADR_PAGE(x1, L_f_sendp)
    ADD_PAGEOFF(x1, L_f_sendp)
    mov     x0, x19
    mov     x2, #36
    bl      SYM(mako_ccfg_parse_flag)
    /* Missing address -> invalid */
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    ADR_PAGE(x1, L_f_saddr)
    ADD_PAGEOFF(x1, L_f_saddr)
    mov     x0, x19
    mov     x2, #63
    bl      SYM(mako_ccfg_parse_flag)
    ADR_PAGE(x1, L_f_scert)
    ADD_PAGEOFF(x1, L_f_scert)
    mov     x0, x19
    mov     x2, #32
    bl      SYM(mako_ccfg_parse_flag)
    /* Cert without key -> invalid */
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    ADR_PAGE(x1, L_f_stkey)
    ADD_PAGEOFF(x1, L_f_stkey)
    mov     x0, x19
    mov     x2, #31
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cbnz    x0, .Lt1_fail

    /* 6. Follow mode requires --follow.source */
    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    ADR_PAGE(x1, L_f_follow)
    ADD_PAGEOFF(x1, L_f_follow)
    mov     x0, x19
    mov     x2, #8
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    ADR_PAGE(x1, L_f_flw_src)
    ADD_PAGEOFF(x1, L_f_flw_src)
    mov     x0, x19
    mov     x2, #30
    bl      SYM(mako_ccfg_parse_flag)
    ADR_PAGE(x1, L_f_flw_dly)
    ADD_PAGEOFF(x1, L_f_flw_dly)
    mov     x0, x19
    mov     x2, #27
    bl      SYM(mako_ccfg_parse_flag)
    ADR_PAGE(x1, L_f_flw_pg)
    ADD_PAGEOFF(x1, L_f_flw_pg)
    mov     x0, x19
    mov     x2, #26
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x19, #CNCFG_FOLLOW_INSERT_DELAY_MS]
    cmp     x1, #50
    b.ne    .Lt1_fail
    ldr     x1, [x19, #CNCFG_FOLLOW_PROOF_GATE_MAX]
    cmp     x1, #16
    b.ne    .Lt1_fail

    /* 7. Out-of-range port, shadow > 1000, unknown flag, argc > 64 */
    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    ADR_PAGE(x1, L_f_bad_port)
    ADD_PAGEOFF(x1, L_f_bad_port)
    mov     x0, x19
    mov     x2, #16
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    mov     x0, x19
    bl      SYM(mako_ccfg_default)
    ADR_PAGE(x1, L_f_bad_shad)
    ADD_PAGEOFF(x1, L_f_bad_shad)
    mov     x0, x19
    mov     x2, #40
    bl      SYM(mako_ccfg_parse_flag)
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    ADR_PAGE(x1, L_f_unknown)
    ADD_PAGEOFF(x1, L_f_unknown)
    mov     x0, x19
    mov     x2, #19
    bl      SYM(mako_ccfg_parse_flag)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    mov     x0, x19
    mov     x1, #65
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_ccfg_parse_argv)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt1_fail

    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ccfg_cli_parse_validate

/* Test 2: Local secp256k1 BlockSigner (ecrecover roundtrip) + Remote HTTP JSON-RPC Signer. */
FN_BEGIN mako_test_bsig_local_and_remote_sim
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..112]: sig65 (65B); [sp+128..159]: digest32 (32B); [sp+160..179]: rec_addr20 (20B) */
    ADR_PAGE(x19, g_cf_bsig)
    ADD_PAGEOFF(x19, g_cf_bsig)
    ADR_PAGE(x20, g_cf_mock_ctx)
    ADD_PAGEOFF(x20, g_cf_mock_ctx)
    ADR_PAGE(x21, g_cf_mock_io)
    ADD_PAGEOFF(x21, g_cf_mock_io)

    /* 1. Local signer rejects all-zero private key */
    add     x0, sp, #128
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    movz    x1, #8453
    add     x2, sp, #128
    ADR_PAGE(x3, L_addr1)
    ADD_PAGEOFF(x3, L_addr1)
    bl      SYM(mako_bsig_init_local)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail

    /* 2. Init local signer with privkey=1 -> addr1, sign payload_hash, ecrecover == addr1 */
    mov     x0, x19
    movz    x1, #8453
    ADR_PAGE(x2, L_priv1)
    ADD_PAGEOFF(x2, L_priv1)
    ADR_PAGE(x3, L_addr1)
    ADD_PAGEOFF(x3, L_addr1)
    bl      SYM(mako_bsig_init_local)
    cbnz    x0, .Lt2_fail

    mov     x0, x19
    ADR_PAGE(x1, L_plhash)
    ADD_PAGEOFF(x1, L_plhash)
    ADR_PAGE(x2, L_addr1)
    ADD_PAGEOFF(x2, L_addr1)
    ADR_PAGE(x3, L_k1)
    ADD_PAGEOFF(x3, L_k1)
    add     x4, sp, #48
    bl      SYM(mako_bsig_sign_block)
    cbnz    x0, .Lt2_fail
    ldr     x1, [x19, #BSIG_SIGNED_CNT]
    cmp     x1, #1
    b.ne    .Lt2_fail

    /* Canonical low-S & ecrecover verification */
    add     x0, sp, #48
    bl      SYM(mako_p2p_check_sig_canon)
    cbnz    x0, .Lt2_fail
    add     x0, sp, #128
    movz    x1, #8453
    ADR_PAGE(x2, L_plhash)
    ADD_PAGEOFF(x2, L_plhash)
    bl      SYM(mako_p2p_signing_hash)
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #48
    add     x3, sp, #(48 + 32)
    ldrb    w4, [sp, #(48 + 64)]
    mov     x5, #1
    bl      SYM(mako_secp_ecrecover_raw)
    cmp     x0, #1
    b.ne    .Lt2_fail
    add     x0, sp, #160
    ADR_PAGE(x1, L_addr1)
    ADD_PAGEOFF(x1, L_addr1)
    bl      SYM(mako_bsig_addr_eq20)
    cmp     x0, #1
    b.ne    .Lt2_fail

    /* 3. Sender address mismatch => MAKO_ERR_INVALID & ERR_CNT == 1 */
    mov     x0, x19
    ADR_PAGE(x1, L_plhash)
    ADD_PAGEOFF(x1, L_plhash)
    ADR_PAGE(x2, L_addr2)
    ADD_PAGEOFF(x2, L_addr2)
    ADR_PAGE(x3, L_k1)
    ADD_PAGEOFF(x3, L_k1)
    add     x4, sp, #48
    bl      SYM(mako_bsig_sign_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    ldr     x1, [x19, #BSIG_ERR_CNT]
    cmp     x1, #1
    b.ne    .Lt2_fail

    /* 4. Remote HTTP JSON-RPC signer over mock IoVtable */
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     x0, x21
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    str     x20, [x21, #IO_VT_CTX]
    ADR_PAGE(x1, cf_mock_clock)
    ADD_PAGEOFF(x1, cf_mock_clock)
    str     x1, [x21, #IO_VT_CLOCK_NS]
    ADR_PAGE(x1, cf_mock_send)
    ADD_PAGEOFF(x1, cf_mock_send)
    str     x1, [x21, #IO_VT_NET_SEND]
    ADR_PAGE(x1, cf_mock_recv)
    ADD_PAGEOFF(x1, cf_mock_recv)
    str     x1, [x21, #IO_VT_NET_RECV]

    mov     x0, x19
    movz    x1, #8453
    ADR_PAGE(x2, L_addr1)
    ADD_PAGEOFF(x2, L_addr1)
    mov     x3, x21
    mov     x4, #7
    ADR_PAGE(x5, L_rem_host)
    ADD_PAGEOFF(x5, L_rem_host)
    mov     x6, #17
    bl      SYM(mako_bsig_init_remote)
    cbnz    x0, .Lt2_fail

    mov     x0, x19
    ADR_PAGE(x1, g_cf_tx)
    ADD_PAGEOFF(x1, g_cf_tx)
    mov     x2, #1024
    ADR_PAGE(x3, g_cf_rx)
    ADD_PAGEOFF(x3, g_cf_rx)
    mov     x4, #1024
    bl      SYM(mako_bsig_bind_bufs)
    cbnz    x0, .Lt2_fail

    /* Valid HTTP 200 signature response with v=0x1b -> normalized to 0 */
    ADR_PAGE(x1, L_http_sig_ok)
    ADD_PAGEOFF(x1, L_http_sig_ok)
    mov     x2, #CF_HTTP_OK_LEN
    stp     x1, x2, [x20, #8]
    mov     x0, x19
    ADR_PAGE(x1, L_plhash)
    ADD_PAGEOFF(x1, L_plhash)
    ADR_PAGE(x2, L_addr1)
    ADD_PAGEOFF(x2, L_addr1)
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_bsig_sign_block)
    cbnz    x0, .Lt2_fail
    ldrb    w1, [sp, #(48 + 31)]
    cmp     w1, #1
    b.ne    .Lt2_fail
    ldrb    w1, [sp, #(48 + 63)]
    cmp     w1, #2
    b.ne    .Lt2_fail
    ldrb    w1, [sp, #(48 + 64)]
    cbnz    w1, .Lt2_fail

    /* High-S remote response rejected with MAKO_ERR_CRYPTO */
    ADR_PAGE(x1, L_http_sig_his)
    ADD_PAGEOFF(x1, L_http_sig_his)
    mov     x2, #CF_HTTP_HIS_LEN
    stp     x1, x2, [x20, #8]
    mov     x0, x19
    ADR_PAGE(x1, L_plhash)
    ADD_PAGEOFF(x1, L_plhash)
    ADR_PAGE(x2, L_addr1)
    ADD_PAGEOFF(x2, L_addr1)
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_bsig_sign_block)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lt2_fail

    /* HTTP 500 rejected with MAKO_ERR_IO */
    ADR_PAGE(x1, L_http_500)
    ADD_PAGEOFF(x1, L_http_500)
    mov     x2, #CF_HTTP_500_LEN
    stp     x1, x2, [x20, #8]
    mov     x0, x19
    ADR_PAGE(x1, L_plhash)
    ADD_PAGEOFF(x1, L_plhash)
    ADR_PAGE(x2, L_addr1)
    ADD_PAGEOFF(x2, L_addr1)
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_bsig_sign_block)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_bsig_local_and_remote_sim

/* Test 3: FollowNode dual-EL sync controller, ActiveProofGate, insert_delay, & L1 origin checks. */
FN_BEGIN mako_test_flwn_proof_gate_and_dual_el_sync
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..191]: L2BlockInfo tmp (128B); [sp+192..271]: BlockInfo tmp1 (80B);
     * [sp+272..351]: BlockInfo tmp2 (80B) */
    ADR_PAGE(x19, g_cf_flwn)
    ADD_PAGEOFF(x19, g_cf_flwn)
    ADR_PAGE(x20, g_cf_eng)
    ADD_PAGEOFF(x20, g_cf_eng)
    ADR_PAGE(x21, g_cf_l1c)
    ADD_PAGEOFF(x21, g_cf_l1c)
    ADR_PAGE(x22, g_cf_l2c)
    ADD_PAGEOFF(x22, g_cf_l2c)
    ADR_PAGE(x23, g_cf_world)
    ADD_PAGEOFF(x23, g_cf_world)
    ADR_PAGE(x24, g_cf_simio)
    ADD_PAGEOFF(x24, g_cf_simio)

    /* Init SimWorld clock & SimIo */
    mov     x0, x23
    mov     x1, #42
    ADR_PAGE(x2, g_cf_simn)
    ADD_PAGEOFF(x2, g_cf_simn)
    mov     x3, #1
    ADR_PAGE(x4, g_cf_simq)
    ADD_PAGEOFF(x4, g_cf_simq)
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    mov     x0, x23
    movz    x1, #0xca00                 /* 1_000_000_000 ns = 1s */
    movk    x1, #0x3b9a, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x24
    mov     x1, x23
    mov     x2, #0
    bl      SYM(mako_sim_bind_io)

    /* Init EngineDriver at genesis 0 (hash=0x4200, l1=10/0x110a), L1Cache, L2Cache */
    ADR_PAGE(x0, g_cf_rcfg)
    ADD_PAGEOFF(x0, g_cf_rcfg)
    mov     x1, #RCFG_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x1, g_cf_rcfg)
    ADD_PAGEOFF(x1, g_cf_rcfg)
    movz    x2, #0x4200
    str     x2, [x1, #RCFG_GENESIS_L2_HASH]
    mov     x2, #1000
    str     x2, [x1, #RCFG_GENESIS_L2_TIME]
    movz    x2, #0x110a
    str     x2, [x1, #RCFG_GENESIS_L1_HASH]
    mov     x2, #10
    str     x2, [x1, #RCFG_GENESIS_L1_NUM]
    mov     x0, x20
    bl      SYM(mako_engine_init)
    mov     x0, x21
    bl      SYM(mako_l1cache_init)
    mov     x0, x22
    bl      SYM(mako_l2cache_init)

    /* Seed canonical L1 block #10 and #11 into L1Cache */
    add     x0, sp, #192
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x1, #0x110a                 /* hash = 0x1100 | 10 */
    str     x1, [sp, #(192 + BINFO_HASH)]
    mov     x1, #10
    str     x1, [sp, #(192 + BINFO_NUMBER)]
    mov     x0, x21
    add     x1, sp, #192
    mov     x2, #1
    bl      SYM(mako_l1cache_put)

    /* Init FollowNode: start_block=1, insert_delay=50ms, ProofGate(max_ahead=2, proofs=0)=>cap=2 */
    mov     x0, x19
    mov     x1, x20
    add     x2, x24, #SIMIO_VT
    mov     x3, #1
    movz    x4, #0xf080                 /* 50_000_000 ns = 0x02faf080 */
    movk    x4, #0x02fa, lsl #16
    bl      SYM(mako_flwn_init)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_flwn_bind_caches)
    mov     x0, x19
    mov     x1, #2
    mov     x2, #0
    bl      SYM(mako_flwn_enable_proof_gate)

    /* Empty queue => IDLE */
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_IDLE
    b.ne    .Lt3_fail

    /* Push sequential blocks 1, 2, 3, 4 into prefetch ring */
    add     x0, sp, #64
    mov     x1, #1
    mov     x2, #10
    mov     x3, #0
    bl      cf_make_l2_blk
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_prefetch_push)
    cbnz    x0, .Lt3_fail

    add     x0, sp, #64
    mov     x1, #2
    mov     x2, #10
    mov     x3, #0
    bl      cf_make_l2_blk
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_prefetch_push)

    add     x0, sp, #64
    mov     x1, #3
    mov     x2, #10
    mov     x3, #0
    bl      cf_make_l2_blk
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_prefetch_push)

    /* Block 4 deliberately has divergent L1 origin hash (salt=0xff) to test origin mismatch */
    add     x0, sp, #64
    mov     x1, #4
    mov     x2, #10
    mov     x3, #0xff
    bl      cf_make_l2_blk
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_prefetch_push)

    /* Step 1: inserts block 1 */
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_INSERTED
    b.ne    .Lt3_fail

    /* Immediate step 2: blocked by insert_delay => WAIT_DELAY */
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_WAIT_DELAY
    b.ne    .Lt3_fail

    /* Advance 50ms -> inserts block 2 */
    mov     x0, x23
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_INSERTED
    b.ne    .Lt3_fail

    /* Advance 50ms -> next_block=3 > proof_cap=2 => WAIT_GATE */
    mov     x0, x23
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_WAIT_GATE
    b.ne    .Lt3_fail

    /* Refresh ProofGate with proofs_latest=2 => cap=4; insert blocks 3 & 4 */
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_flwn_refresh_proof_gate)
    cmp     x0, #4
    b.ne    .Lt3_fail
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_INSERTED
    b.ne    .Lt3_fail
    mov     x0, x23
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_INSERTED
    b.ne    .Lt3_fail
    ldr     x1, [x20, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #4
    b.ne    .Lt3_fail

    /* Promote safe=3, finalized=2 via update_safe_finalized */
    add     x0, sp, #192
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x1, #0x4203
    str     x1, [sp, #(192 + BINFO_HASH)]
    mov     x1, #3
    str     x1, [sp, #(192 + BINFO_NUMBER)]

    add     x0, sp, #272
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x1, #0x4202
    str     x1, [sp, #(272 + BINFO_HASH)]
    mov     x1, #2
    str     x1, [sp, #(272 + BINFO_NUMBER)]

    mov     x0, x19
    add     x1, sp, #192
    add     x2, sp, #272
    bl      SYM(mako_flwn_update_safe_finalized)
    cbnz    x0, .Lt3_fail
    ldr     x1, [x20, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #3
    b.ne    .Lt3_fail
    ldr     x1, [x20, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #2
    b.ne    .Lt3_fail

    /* Promoting safe=4 triggers L1 origin mismatch => MAKO_ERR_CRYPTO & mismatch_cnt == 1 */
    movz    x1, #0x4204
    str     x1, [sp, #(192 + BINFO_HASH)]
    mov     x1, #4
    str     x1, [sp, #(192 + BINFO_NUMBER)]
    mov     x0, x19
    add     x1, sp, #192
    mov     x2, #0
    bl      SYM(mako_flwn_update_safe_finalized)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lt3_fail
    ldr     x1, [x19, #FLWN_L1_MISMATCH_CNT]
    cmp     x1, #1
    b.ne    .Lt3_fail

    /* Hash mismatch on block 3 => MAKO_ERR_CRYPTO */
    movz    x1, #0x9999
    str     x1, [sp, #(192 + BINFO_HASH)]
    mov     x1, #3
    str     x1, [sp, #(192 + BINFO_NUMBER)]
    mov     x0, x19
    add     x1, sp, #192
    mov     x2, #0
    bl      SYM(mako_flwn_update_safe_finalized)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lt3_fail

    /* Cancel => MAKO_FLWN_OUT_CANCELLED */
    mov     x0, x19
    bl      SYM(mako_flwn_cancel)
    mov     x0, x19
    bl      SYM(mako_flwn_step_insert)
    cmp     x0, #MAKO_FLWN_OUT_CANCELLED
    b.ne    .Lt3_fail

    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_flwn_proof_gate_and_dual_el_sync

/* Test 4: Seeded PRNG fuzz over MakoConsCfg validation & FollowNode monotonic head invariants. */
FN_BEGIN mako_test_cli_follow_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..191]: L2BlockInfo (128B); [sp+192..271]: BlockInfo (80B) */
    ADR_PAGE(x19, g_cf_prng)
    ADD_PAGEOFF(x19, g_cf_prng)
    mov     x0, x19
    movz    x1, #0xcf06
    bl      SYM(mako_prng_seed)

    /* Part A: 64 randomized MakoConsCfg validation checks */
    ADR_PAGE(x20, g_cf_cfg)
    ADD_PAGEOFF(x20, g_cf_cfg)
    mov     x21, #0
.Lfz_cfg_loop:
    cmp     x21, #64
    b.hs    .Lfz_flw_start
    mov     x0, x20
    bl      SYM(mako_ccfg_default)
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x22, x0
    and     x1, x22, #3
    str     x1, [x20, #CNCFG_MODE]
    lsr     x1, x22, #2
    movz    x2, #0xffff
    movk    x2, #0x3f, lsl #16          /* low 22 flag bits */
    and     x1, x1, x2
    str     x1, [x20, #CNCFG_FLAGS]
    lsr     x1, x22, #24
    and     x1, x1, #0x7ff              /* 0..2047 shadow blocks */
    str     x1, [x20, #CNCFG_SEQ_SHADOW_BLOCKS]
    mov     x0, x20
    bl      SYM(mako_ccfg_validate)
    tbnz    x0, #63, .Lfz_cfg_next
    /* If accepted, verify core safety invariants hold */
    ldr     x1, [x20, #CNCFG_MODE]
    cmp     x1, #MAKO_NODE_MODE_FOLLOW
    b.hi    .Lfz_fail
    ldr     x1, [x20, #CNCFG_SEQ_SHADOW_BLOCKS]
    cmp     x1, #MAKO_CNCFG_MAX_SHADOW_BLOCKS
    b.hi    .Lfz_fail
    ldr     x2, [x20, #CNCFG_FLAGS]
    /* Remote <-> HasAddr iff */
    ubfx    x3, x2, #13, #1
    ubfx    x4, x2, #20, #1
    cmp     x3, x4
    b.ne    .Lfz_fail
.Lfz_cfg_next:
    add     x21, x21, #1
    b       .Lfz_cfg_loop

.Lfz_flw_start:
    /* Part B: 64-step FollowNode fuzz checking finalized <= safe <= local_safe <= unsafe */
    ADR_PAGE(x20, g_cf_flwn)
    ADD_PAGEOFF(x20, g_cf_flwn)
    ADR_PAGE(x21, g_cf_eng)
    ADD_PAGEOFF(x21, g_cf_eng)
    ADR_PAGE(x22, g_cf_l2c)
    ADD_PAGEOFF(x22, g_cf_l2c)
    add     x0, sp, #64
    mov     x1, #0
    mov     x2, #1
    mov     x3, #0
    bl      cf_make_l2_blk
    mov     x0, x21
    add     x1, sp, #64
    bl      SYM(mako_engine_init)
    mov     x0, x22
    bl      SYM(mako_l2cache_init)
    mov     x0, x20
    mov     x1, x21
    mov     x2, #0
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_flwn_init)
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    bl      SYM(mako_flwn_bind_caches)
    mov     x0, x20
    mov     x1, #4
    mov     x2, #0
    bl      SYM(mako_flwn_enable_proof_gate)

    mov     x23, #1                     /* next block to enqueue */
    mov     x24, #0                     /* step counter */
.Lfz_flw_loop:
    cmp     x24, #64
    b.hs    .Lfz_pass
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x1, x0, #3
    cbz     x1, .Lfz_op_push
    cmp     x1, #1
    b.eq    .Lfz_op_step
    cmp     x1, #2
    b.eq    .Lfz_op_gate
    /* op 3: attempt safe/finalized update at random height in [0, next_block] */
    lsr     x2, x0, #4
    and     x2, x2, #31
    add     x0, sp, #192
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x3, #0x4200
    orr     x3, x3, x2
    str     x3, [sp, #(192 + BINFO_HASH)]
    str     x2, [sp, #(192 + BINFO_NUMBER)]
    mov     x0, x20
    add     x1, sp, #192
    add     x2, sp, #192
    bl      SYM(mako_flwn_update_safe_finalized)
    b       .Lfz_chk_inv
.Lfz_op_push:
    add     x0, sp, #64
    mov     x1, x23
    mov     x2, #1
    mov     x3, #0
    bl      cf_make_l2_blk
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_flwn_prefetch_push)
    tbnz    x0, #63, .Lfz_chk_inv
    add     x23, x23, #1
    b       .Lfz_chk_inv
.Lfz_op_step:
    mov     x0, x20
    bl      SYM(mako_flwn_step_insert)
    b       .Lfz_chk_inv
.Lfz_op_gate:
    ldr     x1, [x20, #FLWN_NEXT_BLOCK]
    mov     x0, x20
    bl      SYM(mako_flwn_refresh_proof_gate)
.Lfz_chk_inv:
    ldr     x1, [x21, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x2, [x21, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x3, [x21, #(ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x4, [x21, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, x2
    b.hi    .Lfz_fail
    cmp     x2, x3
    b.hi    .Lfz_fail
    cmp     x3, x4
    b.hi    .Lfz_fail
    add     x24, x24, #1
    b       .Lfz_flw_loop

.Lfz_pass:
    mov     x0, #0
    b       .Lfz_ret
.Lfz_fail:
    mov     x0, #1
.Lfz_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_cli_follow_fuzz
