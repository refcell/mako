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

#endif /* MAKO_TRIE_INC */
