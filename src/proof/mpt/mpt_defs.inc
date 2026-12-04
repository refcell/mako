/* Stateless MPT witness store and Ethereum Yellow Paper trie constants. */
#ifndef MAKO_PROOF_MPT_DEFS_INC
#define MAKO_PROOF_MPT_DEFS_INC

/* MPT decoded node kinds. */
#define MPT_NODE_EMPTY   0
#define MPT_NODE_LEAF    1
#define MPT_NODE_EXT     2
#define MPT_NODE_BRANCH  3

/* MPT child reference kinds (branch slot or extension child). */
#define MPT_REF_EMPTY    0
#define MPT_REF_HASH     1
#define MPT_REF_INLINE   2

/* Maximum depth / nibbles in a 32-byte Keccak256 key trie. */
#define MPT_MAX_NIBBLES  64

/* WitnessEntry (64 bytes, cache-line aligned): fixed record inside witness store. */
#define WENT_SIZE        64
#define WENT_KEY         0
#define WENT_OFF         32
#define WENT_LEN         40

/* WitnessStore header (48 bytes): zero-alloc preimage witness table. */
#define WSTORE_SIZE        48
#define WSTORE_ENTRIES     0
#define WSTORE_ENTRIES_CAP 8
#define WSTORE_ENTRIES_LEN 16
#define WSTORE_DATA        24
#define WSTORE_DATA_CAP    32
#define WSTORE_DATA_LEN    40

/* Decoded MptNode fixed struct (368 bytes):
 *   [0]     kind (u64: 0..3)
 *   [8]     nib_len (u64: 0..64, for LEAF/EXT)
 *   [16]    val_ptr (u64: LEAF value or EXT child raw RLP ptr)
 *   [24]    val_len (u64: LEAF value or EXT child raw RLP len)
 *   [32]    nibbles[64] (u8[64]: unpacked HP path for LEAF/EXT)
 *   [96]    children[17] (17 x Slice{ptr, len} = 272 bytes, for BRANCH) */
#define MPT_NODE_SIZE       368
#define MPT_NODE_KIND       0
#define MPT_NODE_NIB_LEN    8
#define MPT_NODE_VAL_PTR    16
#define MPT_NODE_VAL_LEN    24
#define MPT_NODE_NIBBLES    32
#define MPT_NODE_CHILDREN   96

/* MptWalkState (80 bytes): cursor and output state for mako_mpt_step_node. */
#define MPT_WALK_SIZE      80
#define MPT_WALK_HASH      0
#define MPT_WALK_PTR       32
#define MPT_WALK_LEN       40
#define MPT_WALK_CURSOR    48
#define MPT_WALK_MODE      56
#define MPT_WALK_VAL_PTR   64
#define MPT_WALK_VAL_LEN   72

/* MakoMptAccount (112 bytes): Ethereum Yellow Paper RLP Account state. */
#define MPT_ACCT_SIZE         112
#define MPT_ACCT_NONCE        0
#define MPT_ACCT_BALANCE      8
#define MPT_ACCT_STORAGE_ROOT 40
#define MPT_ACCT_CODE_HASH    72
#define MPT_ACCT_EXISTS       104

/* OrderedListWalker constants & MakoMptListItem (32 bytes = 1 << 5). */
#define MPT_EMPTY_STRING_CODE 0x80
#define MPT_LIST_MAX_ITEMS    256
#define MPT_LIST_MAX_DEPTH    32
#define MPT_LITEM_SIZE        32
#define MPT_LITEM_VAL_PTR     0
#define MPT_LITEM_VAL_LEN     8
#define MPT_LITEM_RLP_IDX     16
#define MPT_LITEM_NIB_LEN     24

#endif /* MAKO_PROOF_MPT_DEFS_INC */
