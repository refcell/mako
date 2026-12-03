/* OP Stack Preimage Host Server struct layout and hint type constants. */
#ifndef MAKO_PROOF_HOST_DEFS_INC
#define MAKO_PROOF_HOST_DEFS_INC

/* MakoHostServer (48 bytes): serves preimages & routes hints over IoVtable. */
#define HSRV_SIZE         48
#define HSRV_ORACLE_VT    0
#define HSRV_HINT_VT      8
#define HSRV_STORE        16
#define HSRV_ROUTE_CB     24
#define HSRV_ROUTE_CTX    32
#define HSRV_SERVED_CNT   40

/* OP Stack HintType identifiers (specs.base.org / Kona). */
#define HINT_L1_BLOCK_HEADER    1
#define HINT_L1_TRANSACTIONS    2
#define HINT_L1_RECEIPTS        3
#define HINT_L1_BLOB            4
#define HINT_L1_PRECOMPILE      5
#define HINT_L2_BLOCK_HEADER    6
#define HINT_L2_TRANSACTIONS    7
#define HINT_L2_CODE            8
#define HINT_STARTING_L2_OUTPUT 9
#define HINT_L2_STATE_NODE      10
#define HINT_L2_ACCOUNT_PROOF   11
#define HINT_L2_STORAGE_PROOF   12
#define HINT_L2_PAYLOAD_WITNESS 13

#endif /* MAKO_PROOF_HOST_DEFS_INC */
