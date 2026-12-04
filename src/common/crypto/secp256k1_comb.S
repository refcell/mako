/* Pure AArch64 constant-time 4-table 4-bit Lim-Lee Comb for secp256k1 [k]G.
 *
 * Splits reduced 256-bit scalar k (0 <= k < n) into four 64-bit limbs, each split into
 * four 16-bit windows (t = 0..3). Each table T[t][0..15] stores 16 affine points (64B each,
 * 4096B total):
 *   T[t][0] = (0, 0) (masked out via branchless cmov when comb nibble d == 0)
 *   T[t][d] = sum_{b=0..3} d_b * 2^(64*b + 16*t) * G  for d in 1..15.
 *
 * Because k < n and accumulated vs added bit positions are strictly disjoint in every round
 * (with total < 2^255 for i >= 1 and <= k < n for i == 0), P == Q and P == -Q never occur
 * during the 16-round comb, so complete mixed Jacobian+affine addition needs only 8M+3S
 * plus constant-time handling of acc == O and d == 0 (15 doublings + 64 madds total).
 *
 * Register ABI (AAPCS64):
 *   void mako_secp_affine_select16(SecpAffine *dst, const SecpAffine tbl[16], u64 idx)
 *   void mako_secp_jac_madd_nz(SecpJac *dst, const SecpJac *p, const SecpAffine *q)
 *   void mako_secp_comb_step(SecpJac *acc, const U256 *k, u64 bit_i)
 *   void mako_secp_scalar_mul_g_comb(SecpJac *dst, const U256 *k)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 6
.Lsecp_comb_tbl:
    /* Table t=0: stride 2^(64*b + 0) * G (1024B) */
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x59f2815b16f81798, 0x029bfcdb2dce28d9, 0x55a06295ce870b07, 0x79be667ef9dcbbac
    .quad 0x9c47d08ffb10d4b8, 0xfd17b448a6855419, 0x5da4fbfc0e1108a8, 0x483ada7726a3c465
    .quad 0x13b7e0e742d0e6bd, 0xf774d163db0f5e53, 0x82a2147c104d6ecb, 0x3322d401243c4e25
    .quad 0x24f3a2e96c28b2a0, 0x2805f63ea2873af6, 0xbfb019bc4ddaf9b7, 0x56e70797e9664ef5
    .quad 0xdca81127829d122a, 0x8f17f31467e99549, 0x9b8890856a8a9e73, 0x583fdfd9846dd99d
    .quad 0xf3c7719e63c4eac4, 0xb44685a3b734b37a, 0x9f92d2d6572a47a6, 0xabc6232f2ff57d81
    .quad 0x1b7b444c9ec4c0da, 0xe88c5678723ea335, 0x9239c1ad981f162e, 0x8f68b9d2f63b5f33
    .quad 0xf23cbf79501fff82, 0xbbea2cfe95510bfd, 0xde1d90c2b6be215d, 0x662a9f2dba063986
    .quad 0x63c5e885114cbf09, 0x2f27ce937be77e3e, 0xdaa6d12df54a3e33, 0x8b300e513eff872c
    .quad 0x26c6ff28b3b10a39, 0x08f6a7aa9aaf7169, 0x446f0d466b8238ea, 0x1cec30677f43c0cc
    .quad 0xba16ce6a075e9070, 0xbc26893d9b5cfe37, 0xe1ddadfe9c510774, 0x90922d88fe3ae2f4
    .quad 0x653943cc5c08824a, 0x06d74475fce8f4bc, 0x8d101fa7533c615d, 0x7b1903f6742108a9
    .quad 0x1bcfa45c6ebdc96c, 0xe400bc041c7584ba, 0x6395e20e74cf531f, 0x1edd0bb1c5131b30
    .quad 0xa117161be358cf9e, 0xe490d6f02724d11c, 0xf75062f6ee6dd8c9, 0x31e03b2bfba373e4
    .quad 0x7f3b58fa2120e2b3, 0x7a58fdce7f47f9aa, 0xe7be4ae34ce6e521, 0xeaa649f21f51bdba
    .quad 0xd47a5305ba5ad93d, 0x01a6b965f13f7e59, 0xc69a80f89879aa5a, 0xbe3279ed5bbbb03a
    .quad 0xcf291a3327bb4d71, 0x6caf7d6b33524832, 0x6e0ee131766584ee, 0x160cb0f6d064c589
    .quad 0x9d5de55417136e8d, 0xe3f2d4681aab720e, 0xd1378b49ccf75cc2, 0x6920c375c4ff16e1
    .quad 0x3eef9e961a9ee611, 0xfe4d7bf39cc37faf, 0x462aa9b3b321d965, 0x1702da3e208736c5
    .quad 0xfba57bbf3a545ceb, 0x6dbcd7667ea858f5, 0x088e897c680d92f1, 0x468c1fd8bc626c80
    .quad 0xb40f85c7b188660a, 0xc5873c1999bc3c36, 0x3c7b45417f33b54c, 0x4cd3a93c1f8c9bf8
    .quad 0xf8dce38033099cb0, 0x7a167dd62edd2f33, 0x576d89870ffe35b7, 0xd2de0386c68ace5c
    .quad 0x9a9e0a726658bb08, 0xe23c5f2ac589607b, 0xa048ca14f2bfb4c8, 0x4d9a0f89c62c2291
    .quad 0x427b5f310f827294, 0x1ea7a8b59f2c35cd, 0x95442e5685a3c00f, 0x8cb831219b57975a
    .quad 0x4333f0da51f5cf67, 0x6d3ea47cf4f0d3cb, 0x442fda14a05a831f, 0x6a496013016d3e81
    .quad 0xf647318ce52e0f48, 0x5ff3a66e4a0d5ff1, 0x046ed81a61199ba8, 0x578edf083e79c23a
    .quad 0xb8f996f83ea01ea7, 0xc0045d337497bb15, 0xc4749dc96205647c, 0xd89460540efd22c9
    .quad 0x062dcb0912774ad5, 0xcb13f3108be06e3a, 0xca281d35235de1a9, 0xaf8a741269c3645c
    .quad 0x8808ca5fbeb8b1e2, 0x0262b204ea0dda76, 0xb6fffffcddeb356b, 0x52de253afbb83870
    .quad 0x961f40c08f8d21ea, 0x89686278002f03ed, 0x0ff834d738e421ea, 0x3a270d6fd36fb8db
    /* Table t=1: stride 2^(64*b + 16) * G (1024B) */
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x526bad8f83ff4640, 0x53441c7e55552ffe, 0x99ceac05b6262ee0, 0x363d90d447b00c9c
    .quad 0x62003c7f3bee9de9, 0x45b9a89008199ecb, 0x953b445397f33631, 0x04e273adfc732221
    .quad 0x2953cc8d2037fa2d, 0x043ec8f575bfdc43, 0x3d8348414bbf4103, 0xe5037de0afc1d8d4
    .quad 0xe0e5dc841d755bda, 0xbd5f5b03ec481f10, 0xf9f98d09fb990bdd, 0x4571534baa94d3b5
    .quad 0x03454dd2fcc9986e, 0x1897be28a69f6ed8, 0x8249a938bf283085, 0x7f0313e3123d69d5
    .quad 0x482c1e132ebe49d2, 0x92f22adde7aadf39, 0x542e61b4a3ce4ba0, 0x1b351ced25c48fe1
    .quad 0x3cf29eb3de6b80ef, 0x71cbcb967d79424f, 0xd23540c223bcbdc5, 0xb6459e0ee3662ec8
    .quad 0xf30bf0b61a71ba45, 0xc4b3ae6d48e35b2f, 0xe1dadf16e5661db3, 0x067c876d06f3e06d
    .quad 0x613fc6c8e6244f8e, 0xb43804c5ba895180, 0x92fd93912fe518ad, 0x546f60481f5d61c9
    .quad 0xb1d73594fee4db48, 0xcbb759d3c33babbd, 0x57e2eaa88aed6284, 0x90b8763b723141a8
    .quad 0x89d20fa354ccf11c, 0x6158376c3521d803, 0x95d700cd077f002e, 0xa512decdc727f577
    .quad 0x24351bbabf78c2c2, 0xf4d5d918b32e9033, 0xd0f9e1bfa530319d, 0xb65a7ea78fb75214
    .quad 0xb8c5beca3adb4e60, 0x53a01a2057ca9df2, 0x7050da3ffa146f3d, 0x3566b2e9cb4dcf0e
    .quad 0x368f92b758065b7d, 0x988ee7c66afa2ed9, 0xdd0dd11333dfc821, 0x9d39d97db708157b
    .quad 0x6d76a8793180eef9, 0x8d0012209a28b977, 0x7e3acebb1aa07b12, 0xfa50c0f61d22e5f0
    .quad 0x38cd8d7d3f4f2811, 0x5e683293a57a213b, 0xb72cd2872281a68a, 0x6b84c6922397eba9
    .quad 0xfb836ffcb05f1a30, 0xfcec6440304635d0, 0x50d890eabea462c3, 0xb38b5e83245b097c
    .quad 0xb632b98f6960f3e2, 0x9988221d932d936c, 0x93462a6d3e585aa9, 0x93294a620004fbb3
    .quad 0x0e1f7f88b0920132, 0xd9c33c439d3911f1, 0xae5caf6d1b9cd57d, 0x88076840f4d11863
    .quad 0x36b831e483655b44, 0xc625d4eefacaada6, 0x77b14cd8b32fc625, 0xc1d29ea45b88ba01
    .quad 0x95a9873a559e3b19, 0x81745504e951ed53, 0x71d08280237fa8b1, 0xf34589b3b59e2c73
    .quad 0x6d16512f44fb4bb9, 0x3de402b53183fb24, 0xfe26b4924f839a0a, 0xf222a89265cbe1f9
    .quad 0xe91dc03828397ce9, 0x8d97690d85c7de01, 0xfbcfcacdc419b2da, 0xfe5c549ebb96710d
    .quad 0xe3ef5211cbc81966, 0x11db8259bd0707f9, 0xa5050ea25396a483, 0x39abbb6f9d94f1f1
    .quad 0x79f4acf0de9b3091, 0xcd1081c502223fc3, 0x8050eb7d0977ab48, 0x036c43a411d4056a
    .quad 0x43324bdf74e78378, 0xe52fc27f3af600ff, 0x57bcf8d2cf069f68, 0xf5746fe2860a2354
    .quad 0x959341dc0be77001, 0xc0e2ab2072f00dd7, 0xab4c9e4c953860f6, 0xd031cccbfac6b012
    .quad 0x5e104264e8d778ef, 0x913c9c86c486e566, 0x0bb058064688ce35, 0x4eef1cd6b1262326
    .quad 0xa6dbb9274f7d66d3, 0x17ef09d7c0baf1c0, 0xfbbbc7f4ad641325, 0x67b52ccad148829d
    .quad 0xdeda2b480d693c32, 0xb8340894241f1282, 0xe602b63c829dbef1, 0x334fa8f64c1cbbe3
    /* Table t=2: stride 2^(64*b + 32) * G (1024B) */
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0xefd7835b39a48db0, 0x9f1215a29b3c03bf, 0x2791d0a09b7bde45, 0x100f44da696e7167
    .quad 0x0fbd5cd62bc65a09, 0xb7ff4a18ff5195ac, 0x2ec8f3300c090666, 0xcdd9e13192a00b77
    .quad 0x32427e2840fb27b6, 0xc76e3db2be430576, 0x10f238ad61686aa5, 0xfea74e3dbe778b1b
    .quad 0x701d3db7f23cb96f, 0x126b596b973f7b77, 0x7cf674deccb6af93, 0x6e0568db9b0b1329
    .quad 0x6cac51542c8118bc, 0x19bd4b34399ddd98, 0x47248a8d2e9c8949, 0x734cb6a82cefa3b1
    .quad 0xf1b340ad1e410fd5, 0xa2982beec4873539, 0x7b5a3ea4d4de4530, 0xae46e10e42202574
    .quad 0xcbfc99c8ac1f98cd, 0x523489054d7f0308, 0xfaed8a9c1cc66021, 0x9c3919a84a474870
    .quad 0xbe7e5e03d4fc599d, 0x905326f76c64c8e6, 0x584f044bf260e641, 0xddb84f0f4a4ddd57
    .quad 0xc4aacaa8ed7cebed, 0xb75d2dce4fae424e, 0xa01585a2ba20735e, 0x3d75f24bba122399
    .quad 0xcbe4606fd5570dce, 0x9d00bfd72da192c2, 0x9c3ce86ba57b7265, 0x987a22f1ec4edf5e
    .quad 0x211b971573ea0665, 0x86f485d4f3a1abbb, 0xabd242d8cd076f0e, 0x862332ab0ba5dc88
    .quad 0x09af505c7b784911, 0xc89544e8caf4fae7, 0x256625f6ae9a32eb, 0xe2532b72606d1a3f
    .quad 0x79e9f3130deaf885, 0x938ff76e46df21c9, 0x1968f5fba953bb2c, 0xdff538bf29155f27
    .quad 0xf7bae0b131d5d020, 0x5afdc7871a676a8d, 0x11b4f032fa9d53ff, 0x86ba433ec5959167
    .quad 0x884fdff09475b7ba, 0xe039e730e4918b3d, 0x3d3e57edf5018cdb, 0x959396981943785c
    .quad 0xe9b8abf87524f2fd, 0x9c653f64c8709385, 0x8ba0386a4b9cd684, 0x2e7e552888c331dd
    .quad 0x940bef53eefe79e5, 0xc518d286be9b87f3, 0x9e0c7c767833042c, 0x104e2cb511fbe152
    .quad 0xc0d35e0f50bbec83, 0xee4879be4acd0fcc, 0xc8d80f5d006085ee, 0x3c51bc1c72fe1ac1
    .quad 0x06187f61b2de976e, 0x52869e18f5e4b4b6, 0x74d4facd38d332ca, 0x5c1c90b4b3a2f8d9
    .quad 0x98644d09daa37893, 0x682435a8abe39818, 0x17e46617469c53a0, 0x642f963277dc2e64
    .quad 0xad2101c5222f6c54, 0xb05c7a58fa74785e, 0xce55fa79489bcdaf, 0xc1f920fdffe88d54
    .quad 0x32553ab09065e490, 0x7611b9af35329f74, 0x57df19efab7b24c0, 0xb9a787496181c447
    .quad 0x392f156fa80b7ea8, 0x57ab7ca08ae4a8bf, 0xac32074750c4b178, 0x146041b90e781feb
    .quad 0xd343f075845279b2, 0x2d4fe7577387afa5, 0x151e0948a72f3c39, 0x41a6d54e550da168
    .quad 0xb3134ed3075a0010, 0x9fa76f4b7ae93e23, 0xc0db256f7bb4daaa, 0x7668dc27464dd8a3
    .quad 0x150063f59f5da977, 0x3acac5c805efce00, 0xc8e12ffc884493fe, 0x4ab936d888f06bd2
    .quad 0x996fde775d09ea98, 0x16ddf5124145da58, 0xa97a6ca8dc2fb225, 0xc7331f30fbdcdf5a
    .quad 0x838f99e086a86e52, 0x68d39b2977795edd, 0xe4e4f97e9f412aaa, 0xe5cc2c0a30d25352
    .quad 0xb3d686509c21ff71, 0x11e7589dddbe3884, 0x7efd4055423bac67, 0x587a729346957425
    .quad 0x360adc2e8f5a8fc6, 0x6f8bbafbbd69f12e, 0xf671f4230a3f3b4d, 0xb49acb4759942dc3
    /* Table t=3: stride 2^(64*b + 48) * G (1024B) */
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x57545ccc1a37b7c0, 0xec08d0f7bb11069f, 0xa6e000935ef22151, 0x53904faa0b334cdd
    .quad 0x9dcb096b022771c8, 0x13999981e1443469, 0x88c9eccac20d3c1c, 0x5bc087d0bc80106d
    .quad 0x49150a564f676e03, 0xceffc73693e84edd, 0xeb0f6433571e8761, 0xb8da94032a957518
    .quad 0x1488e4e74efdf6e7, 0x92cc584d95ff3b51, 0xd7c99cc9762808b0, 0x2804dfa44805a1e4
    .quad 0xf593abd22bb63774, 0x476edbcb7b6c3080, 0x24184927d9dfde2f, 0xaa7aff4e9c42efd1
    .quad 0xe46a52c02040e0e8, 0xb0a649ec486b4093, 0x99ce0ab221e3708a, 0xc5f69aa1837ec355
    .quad 0xb09eda9c06d903ac, 0xd5f96274e5ad7e5c, 0x63729fd30e7afd2e, 0x0928955ee637a844
    .quad 0xc5180e935bcd091f, 0xac3d26efa8a8d83f, 0x27b78a13093a95ee, 0xc25621003d3f42a8
    .quad 0x249728039292e2b4, 0x78aa03c970a68306, 0xc47f83b28155c4e3, 0xe47d5ab0d77f0d00
    .quad 0x3f41fb1b7c16681c, 0xd15e818256fe2ffe, 0x521cefa05f7b95be, 0x50ff4068ae26b0ba
    .quad 0xd07dcb5a2328f9df, 0x7f40185a09cd9899, 0xab42bf014cbaedfd, 0xef321d887cab6b43
    .quad 0x7ed64329eb959987, 0xe376f908d1b20dca, 0xa3ea1ac4168b4645, 0x44d735b7c385ded6
    .quad 0x3289fbae9c7d8829, 0xdb72db4832c5d1ff, 0x59f90b9b2bf2035f, 0xb0f14d9b7856d05a
    .quad 0xfb895b30bbb461b7, 0x9221c89360e11bc2, 0x1ba943cc64a5ceca, 0xe3b6b254c4cafc47
    .quad 0xbcd6303f6caf666b, 0x7ffcfed3c4b1ce30, 0x62b6979ae817f463, 0x13464a57a78102aa
    .quad 0x3f495a907f6ecc27, 0x48f300a81d0942e1, 0xef7e433453ccb0ca, 0x69be159004614580
    .quad 0xfcc62d00e90176e3, 0x951e6d333e53814d, 0x500a9a5c561c0b1f, 0x235621f61d2b06a1
    .quad 0x9bc9f61e8ca580ca, 0x1cd921b4ce646402, 0x22b8298d52e1a2aa, 0x528d24aed48db962
    .quad 0xaab9e5fcdc5f4da9, 0x98774911e8b6ef7f, 0x100056e169007aba, 0x4f1f90679d3fb0ac
    .quad 0x1f6baeb9989c1247, 0xbfb47651693102de, 0x7c90f2fadf3bd28e, 0x917e1812ef23bff9
    .quad 0x7e1c0c159657c3a6, 0xcd1394e8597fa028, 0x9e64b3dbad818773, 0xa4833b8ea79ac759
    .quad 0xadb887dc9784c71c, 0x8cd5ef7a0f81e8b9, 0xd80cb9b38e10aa9d, 0xd8287e6a99d71196
    .quad 0x4cfe7567f0d0bab8, 0x48773d6caf67a670, 0x443bd67403bcda98, 0x1b83620a98a7bdfc
    .quad 0xb41fd872aa969026, 0x6d2eaf9dbdd1a962, 0xb91bfa4fbeec1fb4, 0xb5483010a192d6c0
    .quad 0x8287bf117aad6aad, 0xe3b8a12e96fa3825, 0x1a37c4c6bfc0dd40, 0x61ddec283a36a565
    .quad 0xe7104b5ab2419f19, 0x18d8dbf954f5d611, 0x1f290be924f9ca21, 0x3c2e85a6d4316bb0
    .quad 0xcaed43a29c1b92d0, 0x90d17d559f6f0f9c, 0x65b6a7b7f239db26, 0x7dc57dcd7c2ab0e8
    .quad 0xa9590947ee1f00d8, 0xf1b200ed9c9921cb, 0x6b40b97af0828a9e, 0x987ac773a4e4057b
    .quad 0xfc7f59ce6946c81d, 0x20929efd039db879, 0xffb8df2bcc299684, 0x20a90a0ba5cbb302
    .quad 0x0bbd1d10b1c0bbcc, 0x9e18caacee543152, 0xed70e5514fe7c20b, 0x6e73d41e61f2bd0b

/* void mako_secp_affine_select16(SecpAffine *dst, const SecpAffine tbl[16], u64 idx).
 * Constant-time 16-entry linear scan of 64-byte affine table. 0-frame leaf. */
FN_BEGIN mako_secp_affine_select16
    mov     x4,  #0
    mov     x5,  #0
    mov     x6,  #0
    mov     x7,  #0
    mov     x8,  #0
    mov     x9,  #0
    mov     x10, #0
    mov     x11, #0
    mov     x3,  #0
.Lsc_sel16_loop:
    ldp     x12, x13, [x1, #0]
    ldp     x14, x15, [x1, #16]
    cmp     x3,  x2
    csel    x4,  x12, x4,  eq
    csel    x5,  x13, x5,  eq
    csel    x6,  x14, x6,  eq
    csel    x7,  x15, x7,  eq
    ldp     x12, x13, [x1, #32]
    ldp     x14, x15, [x1, #48]
    csel    x8,  x12, x8,  eq
    csel    x9,  x13, x9,  eq
    csel    x10, x14, x10, eq
    csel    x11, x15, x11, eq
    add     x1,  x1,  #64
    add     x3,  x3,  #1
    cmp     x3,  #16
    b.lo    .Lsc_sel16_loop
    stp     x4,  x5,  [x0, #0]
    stp     x6,  x7,  [x0, #16]
    stp     x8,  x9,  [x0, #32]
    stp     x10, x11, [x0, #48]
    ret
FN_END mako_secp_affine_select16

/* void mako_secp_jac_madd_nz(SecpJac *dst, const SecpJac *p, const SecpAffine *q).
 * Mixed Jacobian + affine addition (Z2 = 1, 8M + 3S, unscaled). Valid for finite p, q
 * with p.x != q.x. Alias-safe for dst == p (Y1 read before dst->Y, X1/Z1 read before writes).
 * Formula: Z1Z1=Z1^2, H=x2*Z1Z1-X1, R=y2*Z1*Z1Z1-Y1, Z3=Z1*H, H2=H^2, H3=H*H2, V=X1*H2,
 *          X3=R^2-H3-2*V, Y3=R*(V-X3)-Y1*H3.
 * Stack (272B): +48 Z1Z1/Z3, +80 H, +112 R, +144 H2/2V, +176 H3, +208 V, +240 T0. */
FN_BEGIN mako_secp_jac_madd_nz
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0,  sp,  #48
    add     x1,  x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_sqr)
    add     x0,  sp,  #80
    mov     x1,  x21
    add     x2,  sp,  #48
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #80
    add     x1,  sp,  #80
    add     x2,  x20, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)
    add     x0,  sp,  #112
    add     x1,  x21, #32
    add     x2,  x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #112
    add     x1,  sp,  #112
    add     x2,  sp,  #48
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #112
    add     x1,  sp,  #112
    add     x2,  x20, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_sub)
    add     x0,  sp,  #48
    add     x1,  x20, #SECP_JAC_Z
    add     x2,  sp,  #80
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #144
    add     x1,  sp,  #80
    bl      SYM(mako_secp_fp_sqr)
    add     x0,  sp,  #176
    add     x1,  sp,  #80
    add     x2,  sp,  #144
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #208
    add     x1,  x20, #SECP_JAC_X
    add     x2,  sp,  #144
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #240
    add     x1,  sp,  #112
    bl      SYM(mako_secp_fp_sqr)
    add     x0,  sp,  #240
    add     x1,  sp,  #240
    add     x2,  sp,  #176
    bl      SYM(mako_secp_fp_sub)
    add     x0,  sp,  #144
    add     x1,  sp,  #208
    add     x2,  sp,  #208
    bl      SYM(mako_secp_fp_add)
    add     x0,  x19, #SECP_JAC_X
    add     x1,  sp,  #240
    add     x2,  sp,  #144
    bl      SYM(mako_secp_fp_sub)
    add     x0,  sp,  #240
    add     x1,  sp,  #208
    add     x2,  x19, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)
    add     x0,  sp,  #240
    add     x1,  sp,  #112
    add     x2,  sp,  #240
    bl      SYM(mako_secp_fp_mul)
    add     x0,  sp,  #144
    add     x1,  x20, #SECP_JAC_Y
    add     x2,  sp,  #176
    bl      SYM(mako_secp_fp_mul)
    add     x0,  x19, #SECP_JAC_Y
    add     x1,  sp,  #240
    add     x2,  sp,  #144
    bl      SYM(mako_secp_fp_sub)
    ldp     x2,  x3,  [sp, #48]
    ldp     x4,  x5,  [sp, #64]
    stp     x2,  x3,  [x19, #SECP_JAC_Z]
    stp     x4,  x5,  [x19, #(SECP_JAC_Z + 16)]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_secp_jac_madd_nz

/* void mako_secp_comb_step(SecpJac *acc, const U256 *k, u64 bit_i).
 * Processes all 4 sub-tables t=0..3 for slice bit_i in [0..15] in constant time.
 * Stack (256B): +0..+63 saved x29..x24, +64 q_jac[96] (q_aff[64] + Z=1[32]), +160 tmp[96]. */
FN_BEGIN mako_secp_comb_step
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x3,  #1
    stp     x3,  xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    mov     x22, #0
.Lsc_cstep_loop:
    add     x3,  x21, x22, lsl #4
    ldp     x4,  x5,  [x20, #0]
    ldp     x6,  x7,  [x20, #16]
    lsr     x4,  x4,  x3
    lsr     x5,  x5,  x3
    lsr     x6,  x6,  x3
    lsr     x7,  x7,  x3
    and     x4,  x4,  #1
    and     x5,  x5,  #1
    and     x6,  x6,  #1
    and     x7,  x7,  #1
    orr     x23, x4,  x5,  lsl #1
    orr     x23, x23, x6,  lsl #2
    orr     x23, x23, x7,  lsl #3
    add     x0,  sp,  #64
    ADR_PAGE(x1, .Lsecp_comb_tbl)
    ADD_PAGEOFF(x1, .Lsecp_comb_tbl)
    add     x1,  x1,  x22, lsl #10
    mov     x2,  x23
    bl      SYM(mako_secp_affine_select16)
    add     x0,  sp,  #160
    mov     x1,  x19
    add     x2,  sp,  #64
    bl      SYM(mako_secp_jac_madd_nz)
    add     x0,  x19, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    mov     x2,  x0
    add     x0,  sp,  #160
    add     x1,  sp,  #64
    bl      SYM(mako_secp_jac_cmov)
    mov     x0,  x19
    add     x1,  sp,  #160
    mov     x2,  x23
    bl      SYM(mako_secp_jac_cmov)
    add     x22, x22, #1
    cmp     x22, #4
    b.lo    .Lsc_cstep_loop
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_secp_comb_step

/* void mako_secp_scalar_mul_g_comb(SecpJac *dst, const U256 *k).
 * Constant-time 4-table 4-bit Lim-Lee Comb [k]G (15 doublings + 64 madds).
 * Reduces arbitrary 256-bit k once mod n so 0 <= k_red < n, zeroizes stack before return.
 * Stack (160B): +0..+31 saved x29..x20, +32 k_red[32], +64 acc[96]. */
FN_BEGIN mako_secp_scalar_mul_g_comb
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x0,  sp,  #32
    mov     x2,  #0
    bl      SYM(mako_secp_fn_reduce_once)
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0,  sp,  #64
    add     x1,  sp,  #32
    mov     x2,  #15
    bl      SYM(mako_secp_comb_step)
    mov     x20, #15
.Lsc_comb_loop:
    sub     x20, x20, #1
    add     x0,  sp,  #64
    add     x1,  sp,  #64
    bl      SYM(mako_secp_jac_double)
    add     x0,  sp,  #64
    add     x1,  sp,  #32
    mov     x2,  x20
    bl      SYM(mako_secp_comb_step)
    cbnz    x20, .Lsc_comb_loop
    mov     x0,  x19
    add     x1,  sp,  #64
    mov     x2,  #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_secp_scalar_mul_g_comb

