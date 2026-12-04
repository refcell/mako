/* Shared constants and canonical struct layouts for src/execution/trie/. */
#ifndef MAKO_TRIE_INC
#define MAKO_TRIE_INC

/* MPT node types */
#define TRIE_NODE_EMPTY        0
#define TRIE_NODE_LEAF         1
#define TRIE_NODE_EXT          2
#define TRIE_NODE_BRANCH       3
#define TRIE_NODE_HASH         4

/* MPT bounds (Yellow Paper Appendix D: 32-byte keys = 64 nibbles) */
#define TRIE_MAX_KEY_BYTES     32
#define TRIE_MAX_NIBBLES       64
#define TRIE_MAX_HP_BYTES      33
#define TRIE_MAX_REF_BYTES     33
#define TRIE_MAX_RLP_VAL       65536
#define TRIE_RLP_INLINE_LIMIT  32

/* Branch child ref slot layout (48 bytes per slot, 16 slots = 768 bytes):
 *   +0: u8  len        (0 = empty -> 0x80; 1..33 = pre-encoded RLP child_ref; 7B pad)
 *   +8: u8  bytes[40]  (exact child_ref bytes: <32 inline RLP or 33B 0xa0||hash)
 */
#define TRIE_SLOT_LEN          0
#define TRIE_SLOT_DATA         8
#define TRIE_SLOT_SIZE         48
#define TRIE_BRANCH_SLOTS_SIZE 768

/* Sorted input entry { key_ptr, key_len, val_ptr, val_len }: 32 bytes. */
#define TRIE_ENT_KEY_PTR       0
#define TRIE_ENT_KEY_LEN       8
#define TRIE_ENT_VAL_PTR       16
#define TRIE_ENT_VAL_LEN       24
#define TRIE_ENT_SIZE          32

/* Max single value supported inside MakoTrieBuilder's 4096B RLP scratch buffer. */
#define TRIE_BLD_MAX_VAL       3500
#define TRIE_MAX_DEPTH         65

/* Depth-indexed HashBuilder workspace (55360 bytes, 16-byte aligned, zero heap):
 *   +0:     u64 has_cur         +8:   u64 cur_key_len
 *   +16:    u64 cur_val_ptr     +24:  u64 cur_val_len
 *   +32:    u8  cur_key[64]     +96:  u16 masks[65] (130B + 6B pad)
 *   +232:   u64 val_ptrs[65]    +752: u64 val_lens[65] (520B + 8B pad)
 *   +1280:  u8  rlp_buf[4096]   +5376: u8 ref_buf[64]
 *   +5440:  MakoBranchSlot slots[65][16] (65 * 768 = 49920B)
 */
#define TRIE_BLD_HAS_CUR       0
#define TRIE_BLD_CUR_KLEN      8
#define TRIE_BLD_CUR_VPTR      16
#define TRIE_BLD_CUR_VLEN      24
#define TRIE_BLD_CUR_KEY       32
#define TRIE_BLD_MASKS         96
#define TRIE_BLD_VPTRS         232
#define TRIE_BLD_VLENS         752
#define TRIE_BLD_RLP_BUF       1280
#define TRIE_BLD_RLP_CAP       4096
#define TRIE_BLD_REF_BUF       5376
#define TRIE_BLD_SLOTS         5440
#define TRIE_BLD_SIZE          55360

/* Dynamic mutable MPT arena node (384 bytes = (idx<<8) + (idx<<7), 16-byte aligned):
 *   +0:   u8  kind         (0=Empty, 1=Leaf, 2=Ext, 3=Branch)
 *   +1:   u8  key_len      (0..64 nibbles)
 *   +2:   u8  dirty        (0=clean cached ref, 1=needs rehash)
 *   +3:   u8  ref_len      (0..33 bytes in ref[])
 *   +4:   u32 val_len      (0..TRIE_MPT_MAX_VAL bytes in val[])
 *   +8:   i32 children[16] (child node indices, -1=empty; Ext uses children[0])
 *   +72:  u8  key[64]      (unpacked nibbles 0..15)
 *   +136: u8  ref[40]      (cached node_ref <= 33B)
 *   +176: u8  val[208]     (inline value bytes, covers RLP accounts & storage slots)
 */
#define MPT_NODE_KIND          0
#define MPT_NODE_KLEN          1
#define MPT_NODE_DIRTY         2
#define MPT_NODE_RLEN          3
#define MPT_NODE_VLEN          4
#define MPT_NODE_CHILDREN      8
#define MPT_NODE_KEY           72
#define MPT_NODE_REF           136
#define MPT_NODE_VAL           176
#define MPT_NODE_MAX_VAL       208
#define MPT_NODE_SIZE          512
#define MPT_NULL               -1

/* Dynamic mutable MPT header (5552 bytes, 16-byte aligned, zero heap):
 *   +0:    u64 nodes_ptr       +8:   u64 max_nodes
 *   +16:   u64 used_nodes      +24:  i64 root_idx (-1 = empty)
 *   +32:   i64 free_head       +40:  u64 free_count
 *   +48:   u64 count           +56:  u64 root_valid (0 or 1)
 *   +64:   u8  cached_root[32] +96:  u8  rlp_buf[4096]
 *   +4192: MakoBranchSlot tmp_slots[16] (768B -> ends at 4960)
 *   +4960: i64 walk_nodes[65]  (520B -> ends at 5480)
 *   +5480: u8  walk_nibs[65]   (65B + 7B pad -> ends at 5552)
 */
#define MPT_NODES_PTR          0
#define MPT_MAX_NODES          8
#define MPT_USED_NODES         16
#define MPT_ROOT_IDX           24
#define MPT_FREE_HEAD          32
#define MPT_FREE_COUNT         40
#define MPT_COUNT              48
#define MPT_ROOT_VALID         56
#define MPT_CACHED_ROOT        64
#define MPT_RLP_BUF            96
#define MPT_RLP_CAP            4096
#define MPT_TMP_SLOTS          4192
#define MPT_WALK_NODES         4960
#define MPT_WALK_NIBS          5480
#define MPT_SIZE               5552

/* Decoded RLP item view (32 bytes, zero-copy):
 *   +0:  u64 payload_ptr   +8:  u64 payload_len
 *   +16: u64 total_len     +24: u64 is_list (0=string, 1=list)
 */
#define RLP_ITEM_PTR           0
#define RLP_ITEM_PLEN          8
#define RLP_ITEM_TLEN          16
#define RLP_ITEM_IS_LIST       24
#define RLP_ITEM_SIZE          32

/* Proof verifier step status codes (internal):
 *   0 = exclusion proven, 1 = inclusion (val_ptr/val_len set),
 *   2 = continue hashed (exp_hash updated), 3 = continue inline (cur_rlp/cur_len updated),
 *  -1 = MAKO_ERR_INVALID.
 * MakoProofCtx (96 bytes on stack):
 *   +0:  u64 depth         +8:  u64 is_inline
 *   +16: u64 cur_rlp       +24: u64 cur_len
 *   +32: u64 val_ptr       +40: u64 val_len
 *   +48: u8  exp_hash[32]  +80: u64 nibs_ptr   +88: u64 nib_len
 */
#define PCTX_DEPTH             0
#define PCTX_IS_INLINE         8
#define PCTX_CUR_RLP           16
#define PCTX_CUR_LEN           24
#define PCTX_VAL_PTR           32
#define PCTX_VAL_LEN           40
#define PCTX_EXP_HASH          48
#define PCTX_NIBS_PTR          80
#define PCTX_NIB_LEN           88
#define PCTX_SIZE              96

/* EIP-1186 eth_getProof account proof bundle (192 bytes, 16-byte aligned):
 *   +0:   u8  address[20] (+4B pad)   +24:  u64 exists (0=excluded, 1=present)
 *   +32:  u64 nonce                   +40:  u64 proof_count
 *   +48:  U256 balance (32B)          +80:  u8  storage_hash[32]
 *   +112: u8  code_hash[32]           +144: Slice *proof_nodes
 *   +152: u64 max_nodes               +160: u8 *arena
 *   +168: u64 arena_cap               +176: u64 reserved[2]
 */
#define EP_ACC_ADDR            0
#define EP_ACC_EXISTS          24
#define EP_ACC_NONCE           32
#define EP_ACC_PCOUNT          40
#define EP_ACC_BALANCE         48
#define EP_ACC_SHASH           80
#define EP_ACC_CHASH           112
#define EP_ACC_PNODES          144
#define EP_ACC_MAX_NODES       152
#define EP_ACC_ARENA           160
#define EP_ACC_ARENA_CAP       168
#define EP_ACC_SIZE            192

/* EIP-1186 eth_getProof storage slot proof (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:   U256 key (32B)              +32:  U256 value (32B)
 *   +64:  u64 exists (0=excluded, 1)  +72:  u64 proof_count
 *   +80:  Slice *proof_nodes          +88:  u64 max_nodes
 *   +96:  u8 *arena                   +104: u64 arena_cap
 *   +112: u64 reserved[2]
 */
#define EP_STOR_KEY            0
#define EP_STOR_VAL            32
#define EP_STOR_EXISTS         64
#define EP_STOR_PCOUNT         72
#define EP_STOR_PNODES         80
#define EP_STOR_MAX_NODES      88
#define EP_STOR_ARENA          96
#define EP_STOR_ARENA_CAP      104
#define EP_STOR_SHIFT          7
#define EP_STOR_SIZE           128

/* Reth / Base BranchNodeCompact layout (576 bytes, 16-byte aligned):
 *   +0:   u16 state_mask        (bit i = child i present)
 *   +2:   u16 tree_mask         (bit i = child i has subtree branch; subset of state_mask)
 *   +4:   u16 hash_mask         (bit i = child i Keccak hash stored; subset of state_mask)
 *   +6:   u8  has_root_hash     (0 or 1)
 *   +7:   u8  hash_count        (0..16, == popcount(hash_mask))
 *   +8:   u64 reserved          (0)
 *   +16:  u8  root_hash[32]     (valid when has_root_hash == 1)
 *   +48:  u8  hashes[16][32]    (512 bytes; ends at 560, padded to 576)
 */
#define BNODE_STATE_MASK       0
#define BNODE_TREE_MASK        2
#define BNODE_HASH_MASK        4
#define BNODE_HAS_ROOT         6
#define BNODE_HASH_COUNT       7
#define BNODE_ROOT_HASH        16
#define BNODE_HASHES           48
#define BNODE_SIZE             576
#define BNODE_HDR_WIRE         6
#define BNODE_MAX_WIRE         550

/* Sorted BranchNodeCompact cache entry (1024 bytes = 1 << 10, 16-byte aligned):
 *   +0:   u64 path_len          (0..64 nibbles)
 *   +8:   u64 flags             (bit 0: LIVE=1, bit 1: STORAGE=2)
 *   +16:  u8  addr_hash[32]     (zero for AccountTrie, keccak(addr) for StorageTrie)
 *   +48:  u8  path[64]          (unpacked nibbles 0..15, StoredNibbles canonical order)
 *   +128: MakoBranchCompact node (576 bytes -> ends at 704, padded to 1024)
 */
#define BC_ENT_PLEN            0
#define BC_ENT_FLAGS           8
#define BC_ENT_ADDR            16
#define BC_ENT_PATH            48
#define BC_ENT_NODE            128
#define BC_ENT_FLAG_LIVE       1
#define BC_ENT_FLAG_STORAGE    2
#define BC_ENT_SHIFT           10
#define BC_ENT_SIZE            1024

/* Sorted BranchNodeCompact cache header (32 bytes, 16-byte aligned):
 *   +0:  MakoBranchCacheEntry *entries
 *   +8:  u64 cap
 *   +16: u64 len
 *   +24: u64 reserved
 */
#define BC_ENTRIES             0
#define BC_CAP                 8
#define BC_LEN                 16
#define BC_SIZE                32

/* Sorted nibble prefix cursor (64 bytes, 16-byte aligned):
 *   +0:  const MakoBranchCache *cache
 *   +8:  u64 pos                (next entry index 0..cache->len)
 *   +16: u64 is_storage         (0 = AccountTrie, 1 = StorageTrie scoped to addr_hash)
 *   +24: u64 reserved
 *   +32: u8  addr_hash[32]
 */
#define TCUR_CACHE             0
#define TCUR_POS               8
#define TCUR_IS_STORAGE        16
#define TCUR_ADDR              32
#define TCUR_SIZE              64


/* Versioned AccountTrieHistory / StorageTrieHistory entry (1024B = 1 << 10, 16B aligned):
 *   +0:   u64 block_number      (monotonically non-decreasing across appends)
 *   +8:   u64 path_len          (0..64 unpacked nibbles)
 *   +16:  u64 flags             (bit 0: LIVE=1, bit 1: STORAGE=2, bit 2: DELETED=4)
 *   +24:  u64 reserved          (0)
 *   +32:  u8  addr_hash[32]     (zero for AccountTrieHistory, keccak(addr) for StorageTrieHistory)
 *   +64:  u8  path[64]          (unpacked nibbles 0..15)
 *   +128: MakoBranchCompact node (576 bytes -> ends at 704, padded to 1024)
 */
#define THIST_ENT_BLOCK        0
#define THIST_ENT_PLEN         8
#define THIST_ENT_FLAGS        16
#define THIST_ENT_ADDR         32
#define THIST_ENT_PATH         64
#define THIST_ENT_NODE         128
#define THIST_ENT_F_LIVE       1
#define THIST_ENT_F_STORAGE    2
#define THIST_ENT_F_DELETED    4
#define THIST_ENT_SHIFT        10
#define THIST_ENT_SIZE         1024
#define THIST_VER_HDR          8
#define THIST_VER_MAX          558

/* Versioned BranchNodeCompact history store header (64 bytes, 16-byte aligned):
 *   +0:  MakoTrieHistEntry *entries   +8:  u64 cap            +16: u64 len
 *   +24: u64 earliest_block           +32: u64 latest_block   +40: u64 has_window
 *   +48: u64 total_pruned             +56: u64 reserved
 */
#define THIST_ENTRIES          0
#define THIST_CAP              8
#define THIST_LEN              16
#define THIST_EARLIEST         24
#define THIST_LATEST           32
#define THIST_HAS_WIN          40
#define THIST_PRUNED           48
#define THIST_SIZE             64


/* Sorted HashedAccount entry (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:   u8  addr_hash[32]    (keccak256(address), big-endian sort key)
 *   +32:  u64 nonce
 *   +40:  u64 flags            (bit 0: LIVE=1, bit 1: DELETED=2, bit 2: WIPED=4)
 *   +48:  U256 balance         (32B LE, matching MakoDbAccount)
 *   +80:  B256 code_hash       (32B, KECCAK_EMPTY for EOAs)
 *   +112: u8  pad[16]
 */
#define HACC_ENT_ADDR          0
#define HACC_ENT_NONCE         32
#define HACC_ENT_FLAGS         40
#define HACC_ENT_BALANCE       48
#define HACC_ENT_CHASH         80
#define HACC_ENT_F_LIVE        1
#define HACC_ENT_F_DELETED     2
#define HACC_ENT_F_WIPED       4
#define HACC_ENT_SHIFT         7
#define HACC_ENT_SIZE          128

/* Sorted HashedStorage entry (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:   u8  addr_hash[32]    (keccak256(address), primary sort key)
 *   +32:  u8  slot_hash[32]    (keccak256(slot_be32), secondary sort key)
 *   +64:  U256 value           (32B LE, 0 iff DELETED)
 *   +96:  u64 flags            (bit 0: LIVE=1, bit 1: DELETED=2)
 *   +104: u8  pad[24]
 */
#define HSTOR_ENT_ADDR         0
#define HSTOR_ENT_SLOT         32
#define HSTOR_ENT_VAL          64
#define HSTOR_ENT_FLAGS        96
#define HSTOR_ENT_F_LIVE       1
#define HSTOR_ENT_F_DELETED    2
#define HSTOR_ENT_SHIFT        7
#define HSTOR_ENT_SIZE         128

/* Sorted HashedPostState container (64 bytes, 16-byte aligned):
 *   +0:  MakoHashedAccEntry  *accs     +8:  u64 acc_cap     +16: u64 acc_len
 *   +24: MakoHashedStorEntry *slots    +32: u64 slot_cap    +40: u64 slot_len
 *   +48: u64 reserved[2]
 */
#define HSTATE_ACCS            0
#define HSTATE_ACC_CAP         8
#define HSTATE_ACC_LEN         16
#define HSTATE_SLOTS           24
#define HSTATE_SLOT_CAP        32
#define HSTATE_SLOT_LEN        40
#define HSTATE_SIZE            64

/* Two-way merged HashedAccount cursor over (base, overlay) (32 bytes, 16-byte aligned):
 *   +0:  const MakoHashedState *base     (may be NULL)
 *   +8:  const MakoHashedState *overlay  (may be NULL)
 *   +16: u64 base_pos                    (0..base->acc_len)
 *   +24: u64 ov_pos                      (0..overlay->acc_len)
 */
#define HACUR_BASE             0
#define HACUR_OVERLAY          8
#define HACUR_BASE_POS         16
#define HACUR_OV_POS           24
#define HACUR_SIZE             32

/* Two-way merged HashedStorage cursor scoped to addr_hash[32] (80 bytes, 16-byte aligned):
 *   +0:  const MakoHashedState *base     (may be NULL)
 *   +8:  const MakoHashedState *overlay  (may be NULL)
 *   +16: u64 base_pos                    (0..base->slot_len)
 *   +24: u64 ov_pos                      (0..overlay->slot_len)
 *   +32: u64 wiped                       (1 iff overlay marks addr_hash WIPED or DELETED)
 *   +40: u64 reserved
 *   +48: u8  addr_hash[32]
 */
#define HSCUR_BASE             0
#define HSCUR_OVERLAY          8
#define HSCUR_BASE_POS         16
#define HSCUR_OV_POS           24
#define HSCUR_WIPED            32
#define HSCUR_ADDR             48
#define HSCUR_SIZE             80


/* Deduplicated MPT MultiProof node entry (64 bytes = 1 << 6, 16-byte aligned):
 *   +0:  u8  hash[32]      keccak256(rlp_ptr[0..rlp_len))
 *   +32: const u8 *rlp_ptr RLP-encoded trie node bytes
 *   +40: u64 rlp_len       byte length (> 0)
 *   +48: u64 flags         MP_NODE_F_USED (1), MP_NODE_F_ROOT (2)
 *   +56: u64 reserved
 */
#define MP_NODE_HASH           0
#define MP_NODE_PTR            32
#define MP_NODE_LEN            40
#define MP_NODE_FLAGS          48
#define MP_NODE_SIZE           64
#define MP_NODE_SHIFT          6
#define MP_NODE_F_USED         1
#define MP_NODE_F_ROOT         2

/* Deduplicated content-addressed MPT MultiProof container (64 bytes, 16-byte aligned):
 *   +0:  MakoMpNode *nodes   +8:  u64 cap         +16: u64 len
 *   +24: u8 *arena           +32: u64 arena_cap   +40: u64 arena_len
 *   +48: u64 dup_hits        +56: u64 reserved
 */
#define MP_NODES               0
#define MP_CAP                 8
#define MP_LEN                 16
#define MP_ARENA               24
#define MP_ARENA_CAP           32
#define MP_ARENA_LEN           40
#define MP_DUP_HITS            48
#define MP_SIZE                64

/* MultiProof account + storage slots target descriptor (32 bytes = 1 << 5, 16-byte aligned):
 *   +0:  u8  addr[20]        raw Ethereum account address
 *   +20: u32 slot_count      number of raw 32-byte storage slot keys in slots
 *   +24: const U256 *slots   contiguous array of slot_count * U256 slot keys
 */
#define MP_TGT_ADDR            0
#define MP_TGT_SLOTS_LEN       20
#define MP_TGT_SLOTS_PTR       24
#define MP_TGT_SIZE            32
#define MP_TGT_SHIFT           5

/* MultiProof verified account result (256 bytes = 1 << 8, 16-byte aligned).
 * Offsets 0..143 mirror MakoEthAccountProof (EP_ACC_*) verbatim for zero-copy decoding:
 *   +0:   u8  addr[20]       +24:  u64 exists     +32:  u64 nonce
 *   +40:  u64 slot_count     +48:  U256 balance   +80:  u8  storage_hash[32]
 *   +112: u8  code_hash[32]  +144: u64 slot_off   +152: u8  reserved[104]
 */
#define MP_ARES_ADDR           0
#define MP_ARES_EXISTS         24
#define MP_ARES_NONCE          32
#define MP_ARES_SLOT_CNT       40
#define MP_ARES_BALANCE        48
#define MP_ARES_SHASH          80
#define MP_ARES_CHASH          112
#define MP_ARES_SLOT_OFF       144
#define MP_ARES_SIZE           256
#define MP_ARES_SHIFT          8

/* Cursor cache operation tags (matching base/base CursorOp) */
#define CC_OP_NONE             0
#define CC_OP_SEEK             1
#define CC_OP_SEEK_EXACT       2
#define CC_OP_NEXT             3
#define CC_ENT_F_LIVE          1

/* Cached TrieCursor result entry (1024B = 1 << 10, 16-byte aligned):
 *   +0:   u64 op (1=SEEK, 2=SEEK_EXACT, 3=NEXT)    +8:  u64 is_storage (0|1)
 *   +16:  u64 in_plen (0..64)                      +24: u64 found (0|1)
 *   +32:  u64 out_plen (0..64)                     +40: u64 flags (LIVE=1)
 *   +48:  u8  addr_hash[32]                        +80: u8  in_path[64]
 *   +144: u8  out_path[64]                         +208: MakoBranchCompact node (576B -> 784)
 */
#define CC_TENT_OP             0
#define CC_TENT_IS_STOR        8
#define CC_TENT_IN_PLEN        16
#define CC_TENT_FOUND          24
#define CC_TENT_OUT_PLEN       32
#define CC_TENT_FLAGS          40
#define CC_TENT_ADDR           48
#define CC_TENT_IN_PATH        80
#define CC_TENT_OUT_PATH       144
#define CC_TENT_NODE           208
#define CC_TENT_SHIFT          10
#define CC_TENT_SIZE           1024

/* Cached HashedAccount cursor entry (256B = 1 << 8, 16-byte aligned):
 *   +0:   u64 op (1=SEEK, 3=NEXT)   +8:  u64 found (0|1)   +16: u64 flags (LIVE=1)
 *   +32:  u8  in_key[32]            +64: MakoHashedAccEntry val (128B -> 192, pad 64)
 */
#define CC_AENT_OP             0
#define CC_AENT_FOUND          8
#define CC_AENT_FLAGS          16
#define CC_AENT_IN_KEY         32
#define CC_AENT_VAL            64
#define CC_AENT_SHIFT          8
#define CC_AENT_SIZE           256

/* Cached HashedStorage cursor entry (256B = 1 << 8, 16-byte aligned):
 *   +0:   u64 op (1=SEEK, 3=NEXT)   +8:  u64 found (0|1)   +16: u64 flags (LIVE=1)
 *   +32:  u8  addr_hash[32]         +64: u8  in_slot[32]   +96: MakoHashedStorEntry val (128B)
 */
#define CC_SENT_OP             0
#define CC_SENT_FOUND          8
#define CC_SENT_FLAGS          16
#define CC_SENT_ADDR           32
#define CC_SENT_IN_SLOT        64
#define CC_SENT_VAL            96
#define CC_SENT_SHIFT          8
#define CC_SENT_SIZE           256

/* Cached empty-storage flag entry (64B = 1 << 6, 16-byte aligned):
 *   +0:   u8  addr_hash[32]   +32: u64 is_empty (0|1)   +40: u64 flags (LIVE=1)
 */
#define CC_EENT_ADDR           0
#define CC_EENT_EMPTY          32
#define CC_EENT_FLAGS          40
#define CC_EENT_SHIFT          6
#define CC_EENT_SIZE           64

/* Shared request-scoped MakoCursorCache (192B, 16-byte aligned):
 *   +0..+31:   t_ents, t_cap, t_len, t_evict   +32..+63:  a_ents, a_cap, a_len, a_evict
 *   +64..+95:  s_ents, s_cap, s_len, s_evict   +96..+127: e_ents, e_cap, e_len, e_evict
 *   +128: u64 target_block   +136: u64 bound   +144: u64 hits       +152: u64 misses
 *   +160: u64 evictions      +168: u64 flushes +176: u64 reserved[2]
 */
#define CC_T_ENTS              0
#define CC_T_CAP               8
#define CC_T_LEN               16
#define CC_T_EVICT             24
#define CC_A_ENTS              32
#define CC_A_CAP               40
#define CC_A_LEN               48
#define CC_A_EVICT             56
#define CC_S_ENTS              64
#define CC_S_CAP               72
#define CC_S_LEN               80
#define CC_S_EVICT             88
#define CC_E_ENTS              96
#define CC_E_CAP               104
#define CC_E_LEN               112
#define CC_E_EVICT             120
#define CC_TARGET_BLK          128
#define CC_BOUND               136
#define CC_HITS                144
#define CC_MISSES              152
#define CC_EVICTIONS           160
#define CC_FLUSHES             168
#define CC_SIZE                192

/* Block-bound MakoCursorFactory (64B, 16-byte aligned):
 *   +0:  u64 target_block          +8:  const MakoBranchCache *bcache
 *   +16: const MakoHashedState *hbase   +24: const MakoHashedState *hoverlay
 *   +32: MakoCursorCache *cache    +40: u64 flags (BOUND=1, HAS_TRIE=2, HAS_HASHED=4)
 *   +48: u64 cursors_opened        +56: u64 reserved
 */
#define CFAC_TARGET_BLK        0
#define CFAC_BCACHE            8
#define CFAC_HBASE             16
#define CFAC_HOVERLAY          24
#define CFAC_CACHE             32
#define CFAC_FLAGS             40
#define CFAC_OPENED            48
#define CFAC_SIZE              64
#define CFAC_F_BOUND           1
#define CFAC_F_HAS_TRIE        2
#define CFAC_F_HAS_HASHED      4

/* Cached MakoTrieCursor wrapper (256B, 16-byte aligned):
 *   +0:   MakoTrieCursor inner (64B)     +64:  MakoCursorCache *cache
 *   +72:  u64 has_pos   +80:  u64 pos_plen   +88: u64 pending_op  +96: u64 pend_plen
 *   +104: u64 hits      +112: u64 misses     +120: u64 reserved
 *   +128: u8  pos_path[64]               +192: u8  pend_path[64]
 */
#define CTCUR_INNER            0
#define CTCUR_CACHE            64
#define CTCUR_HAS_POS          72
#define CTCUR_POS_PLEN         80
#define CTCUR_PEND_OP          88
#define CTCUR_PEND_PLEN        96
#define CTCUR_HITS             104
#define CTCUR_MISSES           112
#define CTCUR_POS_PATH         128
#define CTCUR_PEND_PATH        192
#define CTCUR_SIZE             256

/* Cached MakoHashedAccCursor wrapper (160B, 16-byte aligned):
 *   +0:   MakoHashedAccCursor inner (32B) +32: MakoCursorCache *cache
 *   +40:  u64 has_pos   +48: u64 pending_op  +56: u64 hits  +64: u64 misses
 *   +80:  u8  pos_key[32]                 +112: u8 pend_key[32]
 */
#define CHACUR_INNER           0
#define CHACUR_CACHE           32
#define CHACUR_HAS_POS         40
#define CHACUR_PEND_OP         48
#define CHACUR_HITS            56
#define CHACUR_MISSES          64
#define CHACUR_POS_KEY         80
#define CHACUR_PEND_KEY        112
#define CHACUR_SIZE            160

/* Cached MakoHashedStorCursor wrapper (208B, 16-byte aligned):
 *   +0:   MakoHashedStorCursor inner (80B) +80: MakoCursorCache *cache
 *   +88:  u64 has_pos   +96: u64 pending_op  +104: u64 hits  +112: u64 misses
 *   +128: u8  pos_slot[32]                 +160: u8 pend_slot[32]
 */
#define CHSCUR_INNER           0
#define CHSCUR_CACHE           80
#define CHSCUR_HAS_POS         88
#define CHSCUR_PEND_OP         96
#define CHSCUR_HITS            104
#define CHSCUR_MISSES          112
#define CHSCUR_POS_SLOT        128
#define CHSCUR_PEND_SLOT       160
#define CHSCUR_SIZE            208

#endif /* MAKO_TRIE_INC */
