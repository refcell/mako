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

/* EIP-4844 Blob preimage hint & field-element oracle constants. */
#define BLOB_COMMITMENT_LEN     48
#define BLOB_VHASH_VERSION      1
#define BLOB_HINT_META_LEN      40
#define BLOB_HINT_WIRE_LEN      88
#define BLOB_FIELD_KEY_LEN      80
#define BLOB_FIELD_ELEMENTS     4096
#define BLOB_FE_BYTES           32


#endif /* MAKO_PROOF_HOST_DEFS_INC */
