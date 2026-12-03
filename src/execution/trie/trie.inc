/* Shared constants and canonical struct layouts for src/execution/trie/. */
#ifndef MAKO_TRIE_INC
#define MAKO_TRIE_INC

/* MPT node types */
#define TRIE_NODE_EMPTY        0
#define TRIE_NODE_LEAF         1
#define TRIE_NODE_EXT          2
#define TRIE_NODE_BRANCH       3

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

#endif /* MAKO_TRIE_INC */
