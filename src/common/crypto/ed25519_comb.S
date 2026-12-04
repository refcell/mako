/* Pure AArch64 constant-time 4-table 4-bit Lim-Lee Comb for Ed25519 base-point [s]B.
 *
 * Splits each 64-bit limb s_q (q in 0..3) into four 16-bit chunks (t in 0..3), reducing
 * [s]B from 256 doublings + 256 full additions (4,352 fe25519_mul) to 15 doublings + 64
 * mixed additions (568 fe25519_mul) with 100% branchless constant-time table selection.
 *
 * Precomputed entry layout EdPrecomp (96 bytes, Z2 = 1):
 *   +0  (32B): YpX = (y + x) mod p
 *   +32 (32B): YmX = (y - x) mod p
 *   +64 (32B): T2d = (2*d*x*y) mod p
 *
 * Register ABI (AAPCS64):
 *   void mako_ed25519_precomp_select16(EdPrecomp *dst, const EdPrecomp tbl[16], u64 idx)
 *   void mako_ed25519_point_madd(EdExt *dst, const EdExt *P1, const EdPrecomp *P2)
 *   void mako_ed25519_comb_step(EdExt *acc, const U256 *s, u64 bit_j)
 *   void mako_ed25519_scalar_mul_base_comb(EdExt *dst, const U256 *s)
 */
#include "mako/abi.inc"

SECTION_RODATA
.p2align 4

/* 4 tables x 16 entries x 96 bytes = 6,144 bytes:
 * T[t][idx] = sum_{q=0..3} ((idx >> q) & 1) * [2^(64*q + 16*t)] B */
.Led_comb_tbl:
/* Comb table 0: multiples of 2^(64*q + 0) * B */
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x2fbc93c6f58c3b85, 0xcf932dc6fb8c0e19, 0x270b4898643d42c2, 0x07cf9d3a33d4ba65
    .quad 0x9d103905d740913e, 0xfd399f05d140beb3, 0xa5c18434688f8a09, 0x44fd2f9298f81267
    .quad 0xabc91205877aaa68, 0x26d9e823ccaac49e, 0x5a1b7dcbdd43598c, 0x6f117b689f0c65a8
    .quad 0xcd2a65e777d1f515, 0x548991878faa60f1, 0xb1b73bbcdabc06e5, 0x654878cba97cc9fb
    .quad 0x51138ec78df6b0fe, 0x5397da89e575f51b, 0x09207a1d717af1b9, 0x2102fdba2b20d650
    .quad 0x969ee405055ce6a1, 0x36bca7681251ad29, 0x3a1af517aa7da415, 0x0ad725db29ecb2ba
    .quad 0x0055c585601e59e8, 0x8793342b66480e60, 0x3e14aad0fe45e44c, 0x26ead8e64813cf2b
    .quad 0xcb75b8b69c8462a4, 0x2dd86fc567d31cd7, 0xcd1972ec881342f6, 0x0975b5970fc12f2f
    .quad 0x63cf2303da5ba743, 0x04bf9d8152f1ba6e, 0x333790d0aa7367da, 0x534670479df6c5ea
    .quad 0x583b04bfacad8ea2, 0x29b743e8148be884, 0x2b1e583b0810c5db, 0x2b5449e58eb3bbaa
    .quad 0x5f3a7562eb3dbe47, 0xf7ea38548ebda0b8, 0x00c3e53145747299, 0x1304e9e71627d551
    .quad 0x789814d26adc9cfe, 0x3c1bab3f8b48dd0b, 0xda0fe1fff979c60a, 0x4468de2d7c2dd693
    .quad 0x2118278de3bc6748, 0xe71ffd60d0b20ef7, 0xf551be51c67bb198, 0x26a13664d0543d4d
    .quad 0x29522d3b13a339ee, 0x855225506cd89529, 0xdfea3ad4acf4f0f1, 0x49d76bba7942742e
    .quad 0x14fa42338d56e61d, 0x191d3946c351299a, 0x247d576da7adb185, 0x4e1fafe3a8fcedc2
    .quad 0x15e7053d236a044c, 0x3cddbcb13b8d87e3, 0x519960d2d321a828, 0x4e559a0f0fc5bba4
    .quad 0xfe00e8769c12701c, 0x95dcdc0a039c3b5f, 0xc169454b0c02eb1b, 0x727021d35f87530c
    .quad 0xa571040727df241e, 0xdf45efaab2900d36, 0xfe6edb5c60a69ade, 0x64fcb73007bbc01d
    .quad 0x38ef58cc6fd390ca, 0xef786575171a98fc, 0x8850b78fc442d65f, 0x6f34c66d6fd086ef
    .quad 0x93f3cbb43898dc04, 0x0791ffb24307b727, 0xd7bd8096ce34981d, 0x0b598b8e8b849f6d
    .quad 0x11cfc18a0cc2f689, 0x81114607b529ce2a, 0x0a9bc046c00b5940, 0x412128b0b1ac66c8
    .quad 0xa66dcc9dc80c1ac0, 0x97a05cf41b38a436, 0xa7ebf3be95dbd7c6, 0x7da0b8f68d7e7dab
    .quad 0xef782014385675a6, 0xa2649f30aafda9e8, 0x4cd1eb505cdfa8cb, 0x46115aba1d4dc0b3
    .quad 0xd40f1953c3b5da76, 0x1dac6f7321119e9b, 0x03cc6021feb25960, 0x5a5f887e83674b4b
    .quad 0x0a8d60180ca2c1f4, 0x815eb0dbcc68df40, 0xd7e67a47b82f4e99, 0x45a02890607f15c0
    .quad 0xfef366d1fd41f184, 0x8b694a1101cfe11e, 0x4b39e15e0150a74d, 0x4013f03d6ad351ba
    .quad 0xbd0282dc6ee065cc, 0x36b994fd224ae646, 0x534e9ad8febce874, 0x482255c1d9f06e4f
    .quad 0x3c03eacf71cef800, 0x90367544ca8afebb, 0x383fea286a29c477, 0x4e8593b0bc655462
    .quad 0x12de114aa3e5638c, 0xba2a4aa929c4f20d, 0x56b0d29d7b8b13a3, 0x6bb91a497b9b7944
    .quad 0x2a49e646c5e7d206, 0xb13ef9cd9263c445, 0x50ab6ce8edab529e, 0x20cf7d79b0ebe39b
    .quad 0xcbd28f4e8ae75c48, 0x3cde029144000b60, 0x373bb9c898bc2170, 0x7c1188539f570886
    .quad 0x7db4939df0fe7dca, 0xf50eb90fcba951ce, 0x098be61c357e1d1d, 0x023562378899469d
    .quad 0x20f6effae15a4c03, 0x2f470a943c778e05, 0x79f50a03fc99de67, 0x38d20188d1061483
    .quad 0x23e811ad0e6315df, 0x0b650d05e2aeb290, 0xb7ba0f59a75d586c, 0x043eedd45e1f4dee
    .quad 0xf6c147f2c7073217, 0xc651b919f3afd20c, 0x258fdbfd7041f802, 0x173c4fa94f45073e
    .quad 0x3d71ea60928df9c4, 0x5b7e78063373562d, 0xd9b0514ca29552b2, 0x1e2a7024993cc472
    .quad 0x601a0fbcd45c811f, 0x24b7bc7d92ec0803, 0xa0cae62b17d2407f, 0x5fcb43ee06225b26
    .quad 0x310509b93509fba4, 0x0d8db37605631b75, 0x97deccba52401c87, 0x044649f411b2e773
    .quad 0x0c0d24ad9598215f, 0x1b7f9026cc36628c, 0x338e2f557016dcea, 0x0c8a1bfa5cc0e58f
    .quad 0x8de703b5681d104c, 0x3d2f7a591263cb45, 0xae710c171ce56c63, 0x6b857c7efcc3e6ca
    .quad 0x79d256b48b2801c0, 0x7e9fbeac3c400fc4, 0xa751ab1d4733ba41, 0x09de2bf5dd418aca
    .quad 0x3bf10ff3eff0687f, 0x5ebaea34f1e37ba2, 0xe49e61261d66034d, 0x5b466e2ac3b242ca
    .quad 0x137eeb6747fbb842, 0x79df5c7560811a8b, 0x5a2ba76f71f8c89a, 0x09952a563bc8ffc2
    .quad 0xa2a8cb4bdc7ef83c, 0x96b5c6fa5f93c226, 0xd4ebeb1b0664e3a5, 0x409b4adce5c6cf2f
    .quad 0x44d53db9834350c4, 0x89299305a5f505b4, 0xfb22faa25949ff2f, 0x69b968a704657d64
/* Comb table 1: multiples of 2^(64*q + 16) * B */
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x7e234c597c6691ae, 0x64889d3d0a85b4c8, 0xdae2c90c354afae7, 0x0a871e070c6a9e1d
    .quad 0x40e87d44744346be, 0x1d48dad415b52b25, 0x7c3a8a18a13b603e, 0x4eb728c12fcdbdf7
    .quad 0x3301b5994bbc8989, 0x736bae3a5bdd4260, 0x0d61ade219d59e3c, 0x3ee7300f2685d464
    .quad 0x2798aaf9b4b75601, 0x5eac72135c8dad72, 0xd2ceaa6161b7a023, 0x1bbfb284e98f7d4e
    .quad 0x89f5058a382b33f3, 0x5ae2ba0bad48c0b4, 0x8f93b503a53db36e, 0x5aa3ed9d95a232e6
    .quad 0x656777e9c7d96561, 0xcb2b125472c78036, 0x65053299d9506eee, 0x4a07e14e5e8957cc
    .quad 0xac3ffbcf2eb02ce4, 0x9df1527b4ca01735, 0x16986a0058a8cfcd, 0x6fe3ecf6bde7e6c0
    .quad 0x3b1bb33b01217010, 0xca892ba5140f8d9b, 0xdf4da453afcd7a72, 0x1565e133aa11b714
    .quad 0x9424d4b8d0f0fba2, 0x2b706b39b8c9dbd7, 0xdb2e100134b55dfe, 0x11ef39e6af7a69a6
    .quad 0x9c18fcfa36048d13, 0x29159db373899ddd, 0xdc9f350b9f92d0aa, 0x26f57eee878a19d4
    .quad 0x559a0cc9782a0dde, 0x551dcdb2ea718385, 0x7f62865b31ef238c, 0x504aa7767973613d
    .quad 0x0cab2cd55687efb1, 0x5180d162247af17b, 0x85c15a344f5a2467, 0x4041943d9dba3069
    .quad 0xb7ff46311b5407ef, 0xcb1d9573777aae6a, 0xa2a73af828726e71, 0x19dc32cd37a2766e
    .quad 0x77661c86ec9cebab, 0x9089a3f5bbee4d1a, 0x65879cb6ac6f82de, 0x77635c84ddd4ca8a
    .quad 0x22517a18fd491bb5, 0xab2443b40416466b, 0x49e5c33752b58513, 0x1aa97ab92b7abb7d
    .quad 0xcb3db14ee864ce0f, 0xa824412f91f60485, 0xdbdde53b00b6a2e0, 0x06230fc9d72ad99d
    .quad 0xc6e9ddd7a120034a, 0x2b7446687013fd0e, 0x626a2ea7b1f29b60, 0x22d4fed9b96c41b8
    .quad 0x29a16759714aebda, 0xa8e9452c4951bc31, 0x18c665196fa66ab9, 0x70d6d8dc00783592
    .quad 0xff73180a40891384, 0xd009807564132cb5, 0xab607f48eda2715e, 0x676809f1bcf0ff42
    .quad 0x82086590df8b6020, 0xe0e0be2e72c2ec8c, 0x4504b4bb81764353, 0x35b94a0da396563a
    .quad 0xb02ce03c47242b34, 0x0827a8a1ed9492a9, 0xf974f462ea3625c7, 0x7cdcc741d31adba3
    .quad 0xf3aa57a22796bb14, 0x883abab79b07da21, 0xe54be21831a0391c, 0x5ee7fb38d83205f9
    .quad 0x9adc0ff9ce5ec54b, 0x039c2a6b8c2f130d, 0x028007c7f0f89515, 0x78968314ac04b36b
    .quad 0x538dfdcb41446a8e, 0xa5acfda9434937f9, 0x46af908d263c8c78, 0x61d0633c9bca0d09
    .quad 0xc279dc34d79923e4, 0xf75cbe0e11496274, 0xc8e6290e7e49a88e, 0x00536e1cbc839c9b
    .quad 0x7f031a48583e5116, 0x4998665b4c6b4ca6, 0x0b608d93addaeec7, 0x4ab2fc48bf055e25
    .quad 0x4abf48d5c132bb66, 0x048b420704fd28f9, 0xeb955fb08de65b9b, 0x2df5fb041a14d155
    .quad 0xf9635b4b7a39f067, 0x4ec4addca4155bef, 0x9a4e94df37101d41, 0x5d3aaf45044eb8ab
    .quad 0x83820fdd4fafb125, 0xaf3cde88f659133d, 0x54930b664c2a7dbe, 0x670d72ce966118da
    .quad 0xd650c6a240ed75c6, 0x8b40507aae08a130, 0xbd78c133213767a1, 0x2fe04ac480c747d9
    .quad 0x64cb235a3e3f47e8, 0xb5557a23929c44b9, 0x3a1e2b339d00686d, 0x090bd485365d4888
    .quad 0xdeb61513ebdcc78b, 0x92e5b670f93a053c, 0x5d82b44b7ca65dbe, 0x0e3e338595f1b51e
    .quad 0x1ac2ccc74a940d90, 0xa373a1dfebf93f16, 0xc92387f82aae779e, 0x1060726a068814bd
    .quad 0x5f88454caea5bcf8, 0xd79f5808402a8dc7, 0xf0348104dc41199e, 0x58a5720b48cd67ba
    .quad 0xc2d88f39389bd524, 0xc8d3d560eb5952e5, 0x6c6cdd2a9b7f41f9, 0x3d2fe4fc3623a831
    .quad 0xf9f73cc7307e9f2c, 0x9a54f52ea544691f, 0x5102368d4e6c0a0d, 0x1d0b9313de77515e
    .quad 0xd54ec4b555d34d4c, 0xc8b97320ceef5adf, 0x11cdeef7896a4ea1, 0x059684fa4f1175ce
    .quad 0xb8147151d9e00b89, 0xf8f8918eb0c31822, 0x200c0eb645992980, 0x12d5fbb13ff2c4b1
    .quad 0x89f8bb629ac34d29, 0xa8deb63ce56f0024, 0x930e20c63b77ebaa, 0x7657263b0d72535c
    .quad 0xe21b495af4fad21e, 0x02c9caa9d76924e2, 0x0bfbc73c03182247, 0x67e790802640df7c
    .quad 0x590e64db700ef0c1, 0x656d6decdabf6c52, 0x5a07351e9af5eef8, 0x25b7baf0da83fabd
    .quad 0xc00f2f66580f515d, 0x500c976a526ec4c2, 0xbdb5246b2dab9a93, 0x30c56e58d360f930
    .quad 0xebb7c365d5dacc32, 0x01f74df153c280b3, 0x456bd70d2c9a7302, 0x61de93819dd2a6ea
    .quad 0xd54d7e1ddf1e6d35, 0xdf399608595d3c97, 0xf711bfcdd4183d30, 0x4c4878be40958447
    .quad 0xbec0ea0132445358, 0x6bd8322a5afe99dd, 0xcfcd0d5fd3aa4fd2, 0x344e1ae3ed3e08d0
/* Comb table 2: multiples of 2^(64*q + 32) * B */
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x8765b69f7b85c5e8, 0x6ff0678bd168bab2, 0x3a70e77c1d330f9b, 0x3a5f6d51b0af8e7c
    .quad 0x61368756a60dac5f, 0x17e02f6aebabdc57, 0x7f193f2d4cce0f7d, 0x20234a7789ecdcf0
    .quad 0x76d20db67178b252, 0x071c34f9d51ed160, 0xf62a4a20b3e41170, 0x7cd682353cffe366
    .quad 0xd598639c12ddb0a4, 0xa5d19f30c024866b, 0xd17c2f0358fce460, 0x07a195152e095e8a
    .quad 0x296fa9c59c2ec4de, 0xbc8b61bf4f84f3cb, 0x1c7706d917a8f908, 0x63b795fc7ad3255d
    .quad 0xa8368f02389e5fc8, 0x90433b02cf8de43b, 0xafa1fd5dc5412643, 0x3e8fe83d032f0137
    .quad 0xfca8ea4159dc4791, 0x0fae3dab8b3aa058, 0xbe13396f4ee996eb, 0x379d09bb51936c6f
    .quad 0xb6601a1bf614affb, 0x8360c886210392ea, 0x4867333c56349198, 0x03224a6ff049c42c
    .quad 0x5e267a306fb88974, 0xbeb84f824f8fb990, 0x6029b7b918c57b0d, 0x60670bbea2357df1
    .quad 0x96eebffb305b2f51, 0xd3f938ad889596b8, 0xf0f52dc746d5dd25, 0x57968290bb3a0095
    .quad 0x4637974e8c58aedc, 0xb9ef22fbabf041a4, 0xe185d956e980718a, 0x2f1b78fab143a8a6
    .quad 0xf71ab8430a20e101, 0xf393658d24f0ec47, 0xcf7509a86ee2eed1, 0x7dc43e35dc2aa3e1
    .quad 0xbc045fde06baafda, 0x47739ae0fb5a4416, 0x7c8463d85d2ee4a6, 0x2203eac504374ad2
    .quad 0x0eff92fea05c01e7, 0x75f7039c895fb7cc, 0x8d6a82179404e0f8, 0x573560a58a9a737a
    .quad 0x86782d1959dd3897, 0x6012366770d83750, 0x9b25d884fce034c3, 0x3e1460c501e23583
    .quad 0x39d004c975e3fb78, 0x18b6e86529b114e0, 0x38ebe25fd16c3194, 0x607d23449e79f5cf
    .quad 0xce240f2c2338841d, 0xf0eccd758631e5d1, 0xa57ee5f1f18a552d, 0x7ab87bc81c9b3233
    .quad 0x7e7f71501b17760e, 0xb6632a86e158a26e, 0x39ea5398be0ac1d5, 0x68a56d9d503ba911
    .quad 0xffe05716c8a5bc9b, 0x066a99e4465e9f43, 0x5f1f7c8b4a91d729, 0x24102bd91c435b3b
    .quad 0xf20b8f9ef4ca0f68, 0xdc05f306e0aef35b, 0xb4666f042d531e9a, 0x383ff5d31b535ee9
    .quad 0x84dcd7cb442b19aa, 0x4118db5fe6b5984d, 0x4fe5dd4621a7dec1, 0x1cc49092d86ef74f
    .quad 0xbb2e00c9193b877f, 0xece3a890e0dc506b, 0xecf3b7c036de649f, 0x5f46040898de9e1a
    .quad 0x739d8845832fcedb, 0xfa38d6c9ae6bf863, 0x32bc0dcab74ffef7, 0x73937e8814bce45e
    .quad 0xb9037116297bf48d, 0xa9d13b22d4f06834, 0xe19715574696bdc6, 0x2cf8a4e891d5e835
    .quad 0xb131a87740b81edc, 0x2529cce1c50a6e37, 0xf87178c43d86df40, 0x3aa294b972690814
    .quad 0x31746c23083ac1c0, 0x3dac7b511c3db42f, 0xd4f12b16228a9f80, 0x40730ab9b1806c0a
    .quad 0x152402f20552a87d, 0xe69f2c7546352008, 0x09d51a513da75873, 0x4e71cd08428677ab
    .quad 0x084abc56d78789ac, 0x5659a9504c34a837, 0xfcbc29ccc8e32d7b, 0x490bad9213a35552
    .quad 0x9b3f9942e038d4e9, 0xeda655ec6cd96aa5, 0xb2a94883f0b1d81f, 0x38639ccf3a65a94a
    .quad 0x2af87c80a7817c8b, 0x3290308bcd31c019, 0xc389cfaea7be274b, 0x6a125aeb10bfe889
    .quad 0xf56e41423ba3c672, 0x573e3974e9368956, 0xd6a2df8ee7a5b7b3, 0x3147f8664a134a97
    .quad 0x961cd0528c5fb918, 0x8120a7a9645ebc80, 0xd448452a0f1e6013, 0x05d53aca06aa1a4c
    .quad 0xc6c34026daed85e1, 0x3cfb0bd6b2d4b1e0, 0x0f12416c370b87cb, 0x0224a2ebaa945a13
    .quad 0x77102749f3fddfe3, 0x093b131779beac52, 0x2c1a5cc1baba54c7, 0x7cc2effd82ed20f9
    .quad 0xfe5e30fe627c7b1c, 0x7d6de30d8d82fc2f, 0x6b7981b11c1bf394, 0x6ef79537955690ef
    .quad 0x317bd4c938ac1d9d, 0x120b22abd43a48c8, 0xd373691a25ba47c7, 0x444f44ebdde79e2d
    .quad 0x6ff950ea2bf4376a, 0x970d30f65b86db4a, 0xfd04f109d2ee3eb1, 0x23654dedb4b8924c
    .quad 0xbb24631daa496a92, 0x9a4dccaa560f5b8e, 0x964c615bfad2d247, 0x0cf07c2d65681c6a
    .quad 0x6b1e6c89d9512bc6, 0xff307335c7992ae0, 0x1e41b43978620616, 0x5f5527f073477c30
    .quad 0xa38193936bd68f25, 0x921a6473fc692aa7, 0xfbaab570102c552b, 0x22260e700da1e96d
    .quad 0xd2dd61e7dbc441a8, 0xf5a113db3004a0f1, 0x49f05e44f70504ce, 0x2a59cd573b07b9a0
    .quad 0x7d785536e116ab23, 0x2d2ffa28e3fee820, 0xf8d8fff8c62f75ce, 0x7626171b15c34f43
    .quad 0x2e9b3e1c2c8cdc4a, 0xf301bddb39292b8f, 0x908063db6f45b448, 0x03d2a9b125c80dff
    .quad 0x3ecadb0a72684fb0, 0x6ddfb9ed18c4f682, 0xa94247e46dbbbaef, 0x2c63df06adb3d562
    .quad 0xfd788e43ba8dd8fc, 0x30fae1c25eb4e217, 0xbd60c01e00568551, 0x066f5248f35c4364
/* Comb table 3: multiples of 2^(64*q + 48) * B */
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x9fe62b434f460efb, 0xded303d4a63607d6, 0xf052210eb7a0da24, 0x237e7dbe00545b93
    .quad 0xce16f74bc53c1431, 0x2b9725ce2072edde, 0xb8b9c36fb5b23ee7, 0x7e2e0e450b5cc908
    .quad 0x013575ed6701b430, 0x231094e69f0bfd10, 0x75320f1583e47f22, 0x71afa699b11155e3
    .quad 0xd6cfd1ef5fddc09c, 0xe82b3efdf7575dce, 0x25d56b5d201634c2, 0x3041c6bb04ed2b9b
    .quad 0xda7c2b256768d593, 0x98c1c0574422ca13, 0xf1a80bd5ca0ace1d, 0x29cdd1adc088a690
    .quad 0x0ff2f2f9d956e148, 0xade797759f356b2e, 0x1a4698bb5f6c025c, 0x104bbd6814049a7b
    .quad 0xe6f461974b61be45, 0x9dffddaac4db0f98, 0x55a46b19d3863eed, 0x3f892e283fb860bc
    .quad 0xf071cedf5811c4cf, 0x692727fce37b3077, 0x3cc54b6183ff1731, 0x3732b2b7d14ca780
    .quad 0x80b871b02851a6c6, 0xa991eb343435cda7, 0x4b8848e7e451a5b7, 0x525901580283fd97
    .quad 0xa2b4dae0b5511c9a, 0x7ac860292bffff06, 0x981f375df5504234, 0x3f6bd725da4ea12d
    .quad 0xeb18b9ab7f5745c6, 0x023a8aee5787c690, 0xb72712da2df7afa9, 0x36597d25ea5c013d
    .quad 0x734d8d7b106058ac, 0xd940579e6fc6905f, 0x6466f8f99202932d, 0x7b7ecc19da60d6d0
    .quad 0xf807ec2027a70a3d, 0xd6a3962c6d9836ba, 0x8070eb613d306d3c, 0x15e727fd32af05e0
    .quad 0x18acc4e12a65e9e1, 0x47d9f30eef373276, 0x4b6aa9f1e3067f56, 0x57e48fbddd727456
    .quad 0x883fadefe66e357a, 0xe9e836281ec10342, 0xf9fc8fc158ad1110, 0x7fc676c8782c85f4
    .quad 0x547edf3cd9761e9e, 0x0e5e8e02240693e7, 0xede968c76ceeadb6, 0x4cc47a95deeee792
    .quad 0x87509c1865fc02c5, 0x5d1be84366791bca, 0x2daca617f6b5a4f1, 0x5642e38044e8ec83
    .quad 0x5a45463bcfa6e606, 0xd0b3d7a28c80c286, 0x873d916ce0e6a5f0, 0x00c7e5277c10189c
    .quad 0xd126a0371e41e81d, 0x2a50e48141af2c9f, 0x56b4f18f2fbf614a, 0x124df79d5633b705
    .quad 0xd61be13f24723056, 0xeea69dfb920e3500, 0x90b6248dee3bde3d, 0x4f14418a17ddec3a
    .quad 0xda91ce9ed471abc0, 0xda7301444215a0c7, 0x63286bd80d008b01, 0x0a3fafe5151521c0
    .quad 0xe1b7f29362730383, 0x4b5279ffebca8a2c, 0xdafc778abfd41314, 0x7deb10149c72610f
    .quad 0x51f048478f387475, 0xb25dbcf49cbecb3c, 0x9aab1244d99f2055, 0x2c709e6c1c10a5d6
    .quad 0xcb62af6a8766ee7a, 0x66cbec045553cd0e, 0x588001380f0be4b5, 0x08e68e9ff62ce2ea
    .quad 0xec20e624645c2b53, 0xc6aaac39974b001a, 0x33202dbeabe610a3, 0x31cbb935bab3702c
    .quad 0x9f9bdb3d6f894a25, 0xb39964ed6e26998a, 0xe36f8426e6e3c9d1, 0x195173bab5a696aa
    .quad 0x1a7a1d4a557e278a, 0x6c32614def7162a9, 0x9e0660bd654d46a0, 0x6dacee774e36413a
    .quad 0x3706f65f040d6ccf, 0xd88f03f4c9557ecc, 0x0e4c946f976af9cf, 0x436447578bad794f
    .quad 0xd29326b3efb662fb, 0x42c698833aadd11b, 0xd07fba5a2860cc55, 0x0bb93d9685aa8e3e
    .quad 0x557465737f5a3192, 0x9a02c895284c79d6, 0x906b32d5ff899726, 0x7aaa0536b32d143e
    .quad 0xabb0f764165519fc, 0x7bfedc55b007ced6, 0xd96d63a12f265b4a, 0x7408466679330306
    .quad 0x959d58974e4032ee, 0x81e09e09e1aaaa33, 0x3c7c2e8e9fe770fd, 0x5676859d4c6861c5
    .quad 0xe50c0164d32f8f19, 0xea22fee5abe7ac09, 0x04d4b088904239d8, 0x28137cd3b1922862
    .quad 0x02f20ded897c0097, 0x0e9d0053906430ae, 0xb4a315dd22beed17, 0x6366a745f62b6c24
    .quad 0x1dfa979169f06b4a, 0x531607182fb44fb6, 0x315e4902961f010b, 0x7d956ca973de6d66
    .quad 0x870132401cc5d52f, 0x26a9cb24c39a0cbc, 0x0ac77d8126096748, 0x6d450ffc7ec164a7
    .quad 0xa0714ed0711fb32f, 0xabedbd3af51b3576, 0xb3548a2e8aad85af, 0x383367f005e37a7d
    .quad 0xbaa0f45c34bfb13a, 0x41127afe12f0c6aa, 0x06c66eb38bf400ef, 0x460d769e31b0d403
    .quad 0x37a45af170f29aac, 0xad5eb40fdf290029, 0x7e11221c3523fd12, 0x685450770eda4671
    .quad 0xb27560645d3f8159, 0x97e805cbaa188e96, 0x5d3811926cca7a6c, 0x7c723c26541e64ef
    .quad 0xad6a9dfcd0e57bfd, 0xe8bb6ee940862edc, 0xca544ef3ed4a2331, 0x0845e8ce4e7b775b
    .quad 0x0d8b579f664b4860, 0x770a8a9ff5f8012b, 0x676b76f366060ecf, 0x703bb9cabae092e0
    .quad 0x89cde1aeddcb0404, 0x704174a28af678d2, 0x9d824bd6b4e83625, 0x46f502160d0d77fb
    .quad 0x1a1b6b880ed092b3, 0xe71c9a5e01051619, 0x29829787c2d2a6f3, 0x702b6760d49e1146
    .quad 0xb489806502701bcd, 0x8f5db0c5a229e54d, 0x532e1a3f0af39e68, 0x0960caf6e4de2b8c

.text

/* void mako_ed25519_precomp_select16(EdPrecomp *dst, const EdPrecomp tbl[16], u64 idx)
 * Constant-time linear scan selecting tbl[idx] for idx < 16 (defaults to tbl[0] if idx >= 16).
 * Keeps all 12 limbs (96B) in caller-saved x4..x15 with zero stack frame and zero secret branches.
 */
FN_BEGIN mako_ed25519_precomp_select16
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x1, #32]
    ldp     x10, x11, [x1, #48]
    ldp     x12, x13, [x1, #64]
    ldp     x14, x15, [x1, #80]
    add     x1, x1, #96
    mov     x3, #1
.Led_sel16_loop:
    cmp     x3, x2
    ldp     x16, x17, [x1, #0]
    csel    x4, x16, x4, eq
    csel    x5, x17, x5, eq
    ldp     x16, x17, [x1, #16]
    csel    x6, x16, x6, eq
    csel    x7, x17, x7, eq
    ldp     x16, x17, [x1, #32]
    csel    x8, x16, x8, eq
    csel    x9, x17, x9, eq
    ldp     x16, x17, [x1, #48]
    csel    x10, x16, x10, eq
    csel    x11, x17, x11, eq
    ldp     x16, x17, [x1, #64]
    csel    x12, x16, x12, eq
    csel    x13, x17, x13, eq
    ldp     x16, x17, [x1, #80]
    csel    x14, x16, x14, eq
    csel    x15, x17, x15, eq
    add     x1, x1, #96
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Led_sel16_loop
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
    stp     x8, x9, [x0, #32]
    stp     x10, x11, [x0, #48]
    stp     x12, x13, [x0, #64]
    stp     x14, x15, [x0, #80]
    ret
FN_END mako_ed25519_precomp_select16

/* void mako_ed25519_point_madd(EdExt *dst, const EdExt *P1, const EdPrecomp *P2)
 * Complete mixed twisted-Edwards addition (madd-2008-hwcd-3, Z2 = 1; 7 fe25519_mul).
 * Stack (240B): t0(+48), t1(+80), t2(+112), t3(+144), t4(+176), t5(+208). Alias-safe for dst==P1.
 */
FN_BEGIN mako_ed25519_point_madd
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48                 /* t0 = Y1 - X1 */
    add     x1, x20, #32
    mov     x2, x20
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #48                 /* t0 = A = (Y1 - X1) * YmX2 */
    add     x1, sp, #48
    add     x2, x21, #32
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80                 /* t1 = Y1 + X1 */
    add     x1, x20, #32
    mov     x2, x20
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #80                 /* t1 = B = (Y1 + X1) * YpX2 */
    add     x1, sp, #80
    mov     x2, x21
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #112                /* t2 = C = T1 * T2d2 */
    add     x1, x20, #96
    add     x2, x21, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #144                /* t3 = D = 2 * Z1 */
    add     x1, x20, #64
    add     x2, x20, #64
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #176                /* t4 = E = B - A */
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #208                /* t5 = F = D - C */
    add     x1, sp, #144
    add     x2, sp, #112
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #80                 /* t1 = H = B + A */
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #48                 /* t0 = G = D + C */
    add     x1, sp, #144
    add     x2, sp, #112
    bl      SYM(mako_fe25519_add)
    mov     x0, x19                     /* dst.X = E * F */
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #32                /* dst.Y = G * H */
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #64                /* dst.Z = F * G */
    add     x1, sp, #208
    add     x2, sp, #48
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #96                /* dst.T = E * H */
    add     x1, sp, #176
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_ed25519_point_madd

/* void mako_ed25519_comb_step(EdExt *acc, const U256 *s, u64 bit_j)
 * Adds T[t][idx(s, 16*t + bit_j)] into acc for t = 0..3 (bit_j < 16), constant-time.
 * Stack (144B): regs(+0..47), tmp[96](+48..143).
 */
FN_BEGIN mako_ed25519_comb_step
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Led_comb_t_loop:
    add     x3, x21, x22, lsl #4        /* shift = bit_j + 16*t < 64 */
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    lsr     x4, x4, x3
    and     x2, x4, #1
    lsr     x5, x5, x3
    and     x5, x5, #1
    orr     x2, x2, x5, lsl #1
    lsr     x6, x6, x3
    and     x6, x6, #1
    orr     x2, x2, x6, lsl #2
    lsr     x7, x7, x3
    and     x7, x7, #1
    orr     x2, x2, x7, lsl #3          /* idx in 0..15 */
    ADR_PAGE(x1, .Led_comb_tbl)
    ADD_PAGEOFF(x1, .Led_comb_tbl)
    lsl     x8, x22, #10                /* 1024 * t */
    add     x8, x8, x22, lsl #9         /* 1536 * t = 16 * 96 * t */
    add     x1, x1, x8
    add     x0, sp, #48
    bl      SYM(mako_ed25519_precomp_select16)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_ed25519_point_madd)
    add     x22, x22, #1
    cmp     x22, #4
    b.lo    .Led_comb_t_loop
    add     x0, sp, #48
    mov     x1, #96
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_ed25519_comb_step

/* void mako_ed25519_scalar_mul_base_comb(EdExt *dst, const U256 *s)
 * Constant-time 4-table 4-bit Lim-Lee Comb base-point scalar multiplication: dst = [s]B.
 * Stack (176B): regs(+0..47), acc[128](+48..175). Alias-safe.
 */
FN_BEGIN mako_ed25519_scalar_mul_base_comb
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    bl      SYM(mako_ed25519_point_identity)
    mov     x21, #16
.Led_comb_j_loop:
    sub     x21, x21, #1
    cmp     x21, #15
    b.eq    .Led_comb_skip_dbl
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_ed25519_point_double)
.Led_comb_skip_dbl:
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ed25519_comb_step)
    cbnz    x21, .Led_comb_j_loop
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_ed25519_point_cmov)
    add     x0, sp, #48
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_ed25519_scalar_mul_base_comb
