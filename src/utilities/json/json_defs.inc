/* Canonical struct offsets and constants for src/utilities/json (RFC 8259). */
#ifndef MAKO_JSON_DEFS_INC
#define MAKO_JSON_DEFS_INC

/* Token kinds. */
#define JSON_TOK_EOF      0
#define JSON_TOK_LBRACE   1
#define JSON_TOK_RBRACE   2
#define JSON_TOK_LBRACK   3
#define JSON_TOK_RBRACK   4
#define JSON_TOK_COLON    5
#define JSON_TOK_COMMA    6
#define JSON_TOK_STRING   7
#define JSON_TOK_NUMBER   8
#define JSON_TOK_TRUE     9
#define JSON_TOK_FALSE    10
#define JSON_TOK_NULL     11

/* TigerStyle explicit nesting depth bound (zero unbounded recursion). */
#define JSON_MAX_DEPTH    32

/* MakoJsonTok: 24 bytes. */
#define JSON_TOK_KIND     0
#define JSON_TOK_OFF      8
#define JSON_TOK_LEN      16
#define JSON_TOK_SIZE     24

/* MakoJsonWriter: 24 bytes. */
#define JSON_W_BUF        0
#define JSON_W_CAP        8
#define JSON_W_LEN        16
#define JSON_W_SIZE       24

#endif /* MAKO_JSON_DEFS_INC */
