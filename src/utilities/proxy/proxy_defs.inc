/* Trusted-proxy IPv4 CIDR allowlist & X-Forwarded-For layout (base/base trusted-proxy). */
#ifndef MAKO_PROXY_DEFS_INC
#define MAKO_PROXY_DEFS_INC

/* MakoIpv4Cidr: 16 bytes (host-order u32 values zero-extended to u64). */
#define PROXY_CIDR_NET      0
#define PROXY_CIDR_MASK     8
#define PROXY_CIDR_SIZE     16

/* MakoTrustedProxy: up to 16 IPv4 CIDRs = 8 + 16*16 = 264 -> 272 bytes (16B aligned). */
#define PROXY_MAX_CIDRS     16
#define PROXY_COUNT         0
#define PROXY_CIDRS         8
#define PROXY_SIZE          272

#endif /* MAKO_PROXY_DEFS_INC */
