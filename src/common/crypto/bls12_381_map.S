/* EIP-2537 BLS12-381 MAP_FP_TO_G1 (0x10) & MAP_FP2_TO_G2 (0x11):
 * Simplified SWU (RFC 9380) + 11-/3-isogenies + fast cofactor clearing. */

#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.balign 16
.globl SYM(mako_bls_inv2)
SYM(mako_bls_inv2):
    .quad 0x1804000000015554, 0x855000053ab00001, 0x633cb57c253c276f
    .quad 0x6e22d1ec31ebb502, 0xd3916126f2d14ca2, 0x17fbb8571a006596
.globl SYM(mako_bls_map1_a)
SYM(mako_bls_map1_a):
    .quad 0x2f65aa0e9af5aa51, 0x86464c2d1e8416c3, 0xb85ce591b7bd31e2
    .quad 0x27e11c91b5f24e7c, 0x28376eda6bfc1835, 0x155455c3e5071d85
.globl SYM(mako_bls_map1_b)
SYM(mako_bls_map1_b):
    .quad 0xfb996971fe22a1e0, 0x9aa93eb35b742d6f, 0x8c476013de99c5c4
    .quad 0x873e27c3a221e571, 0xca72b5e45a52d888, 0x06824061418a386b
.globl SYM(mako_bls_map1_z)
SYM(mako_bls_map1_z):
    .quad 0x886c00000023ffdc, 0x0f70008d3090001d, 0x77672417ed5828c3
    .quad 0x9dac23e943dc1740, 0x50553f1b9c131521, 0x078c712fbe0ab6e8
.globl SYM(mako_bls_map1_az)
SYM(mako_bls_map1_az):
    .quad 0x7f674ea0a8915178, 0xb0f945fc13b8fa65, 0x4b46759a38e87d76
    .quad 0x2e7a929641bbb6a1, 0x1668ddfa462bf6b6, 0x00960e2ed1cf294c
.globl SYM(mako_bls_iso11_xnum)
SYM(mako_bls_iso11_xnum):
    .quad 0x72db2a50658d767b, 0x8abf91faa257b3d5, 0xe969d6833764ab47
    .quad 0x464170142a1009eb, 0xb14f01aadb30be2f, 0x18ae6a856f40715d
    .quad 0xe6b0617e7dd929c7, 0xfe6e37d442537375, 0x1dafdeda137a489e
    .quad 0xe4efd1ad3f767ceb, 0x4a51d8667f0fe1cf, 0x054fdf4bbf1d821c
    .quad 0x0de5c357bff57107, 0x0a0db4ae6b1a10b2, 0xe256bb67b3b3cd8d
    .quad 0x8ad456574e9db24f, 0x0443915f50fd4179, 0x098c4bf7de8b6375
    .quad 0xe67245ba78d5b00b, 0x8456ba9a1f186475, 0x7888bff6e6b33bb4
    .quad 0xe21585b9a30f86cb, 0x05a69cdcef55feee, 0x09e699dd9adfa5ac
    .quad 0x79f4f0490f06a8a6, 0x85f894a88030fd81, 0x12da3054b18b6410
    .quad 0xe2a57f6505880d65, 0xbba074f260e400f1, 0x08b76279f621d028
    .quad 0x23c5f0c953402dfd, 0x7a43ff6958ce4fe9, 0x2c390d3d2da5df63
    .quad 0xd0df5c98e1f9d70f, 0xffd89869a572b297, 0x1277ffc72f25e8fe
    .quad 0x6ddd93e2f43626b7, 0xa5482c9aa1ccd7bd, 0x143245631883f4bd
    .quad 0x2e0a94ccf77ec0db, 0xb0282d480e56489f, 0x18f4bfcbb4368929
    .quad 0x90ee774bd6a74d45, 0x7ada1c8a41bfb185, 0x0f1a8953b325f464
    .quad 0x104c24211be4805c, 0x169139d319ea7a8f, 0x09f20ead8e532bf6
    .quad 0x494e212870f72741, 0xab9be52fbda43021, 0x26f5577994e34c3d
    .quad 0x049dfee82aefbd60, 0x65dadd7828505289, 0x0e93d431ea011aeb
    .quad 0xa542583a480b664b, 0xfc7169c026e568c6, 0x5ba2ef314ed8b5a6
    .quad 0x5b5491c05102f0e7, 0xdf6e99707d2a0079, 0x0784151ed7605524
    .quad 0x898985385cdbbd8b, 0x3c79e43cc7d966aa, 0x1597e193f4cd233a
    .quad 0x8637ef1e4d6623ad, 0x11b22deed20d827b, 0x07097bc5998784ad
    .quad 0x4d18b6f3af00131c, 0x19fa219793fee28c, 0x3f2885f1467f19ae
    .quad 0x23dcea34f2ffb304, 0xd15b58d2ffc00054, 0x0913be200a20bef4
.globl SYM(mako_bls_iso11_xden)
SYM(mako_bls_iso11_xden):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x997614c97bacbf07, 0x61f86372b99192c0, 0x5b8c95fc14353fc3
    .quad 0xca2b066c2a87492f, 0x16178f5bbf698711, 0x12a6dcd7f0f4e0e8
    .quad 0x1be3ff439c1316fd, 0x9965243a7571dfa7, 0xc7f7f62962f5cd81
    .quad 0x32c6aa9af394361c, 0xbbc2ee18e1c227f4, 0x0c102cbac531bb34
    .quad 0x693c08747876c8f7, 0x22c9850bf9cf80f0, 0x8e9071dab950c124
    .quad 0x89bc62d61c7baf23, 0xbc6be2d8dad57c23, 0x17916987aa14a122
    .quad 0xd41f761151b23f8f, 0x32a92465435719b3, 0x64f436e888c62cb9
    .quad 0xdf70a9a1f757c6e4, 0x6933a38d5b594c81, 0x0c6f7f7237b46606
    .quad 0xfb918622cd141920, 0x4a4c64423ecaddb4, 0x0beb232927f7fb26
    .quad 0x30f94df6f83a3dc2, 0xaeedd424d780f388, 0x06cc402dd594bbeb
    .quad 0x587f65ae6acb057b, 0x1444ef325140201f, 0xfbf995e71270da49
    .quad 0xccda066072436a42, 0x7408904f0f186bb2, 0x13b93c63edf6c015
    .quad 0xe349cc118278f041, 0xd487228f2f3204fb, 0xc9d325849ade5150
    .quad 0x43a92bd69c15c2df, 0x1c2c7844bc417be4, 0x12025184f407440c
    .quad 0x9885c2a6449fecfc, 0x4a2b54ccd37733f0, 0x17da9ffd8738c142
    .quad 0xa0fba72732b3fafd, 0xff364f36e54b6812, 0x0f29c13c660523e2
    .quad 0x23279a3ba506c1d9, 0x92cfca0a9465176a, 0x3b294ab13755f0ff
    .quad 0x116dda1c5070ae93, 0xed4530924cec2045, 0x083383d6ed81f1ce
    .quad 0xb962a077fdb0f945, 0xa6a9740fefda13a0, 0xc14d568c3ed6c544
    .quad 0xb43fc37b908b133e, 0x9c0b3ac929599016, 0x0165aa6c93ad115f
.globl SYM(mako_bls_iso11_ynum)
SYM(mako_bls_iso11_ynum):
    .quad 0x872aa6c17d985097, 0xeecc53161264562a, 0x07afe37afff55002
    .quad 0x54759078e5be6838, 0xc4b92d15db8acca8, 0x106d87d1b51d13b9
    .quad 0xea748d4b6e405346, 0x91e9079c2c02d58f, 0x41064965946d9b59
    .quad 0xa06731f1d2bbe1ee, 0x07f897e267a33f1b, 0x1017290919210e5f
    .quad 0x93096bb538d64615, 0x6f2a2619951d823a, 0x8f66b3ea59514fa4
    .quad 0xf563e63704f7092f, 0x724b136c4cf2d9fa, 0x046959cfcfd0bf49
    .quad 0xb416af000745fc20, 0x8e563e9d1ea6d0f5, 0x7c763e17763a0652
    .quad 0x01458ef0159ebbef, 0x8346fe421f96bb13, 0x0d2d7b829ce324d2
    .quad 0xb55ebf900b8a3e17, 0xfedc77ec1a9201c4, 0x1f07db10ea1a4df4
    .quad 0x0dfbd15dc41a594d, 0x389547f2334a5391, 0x02419f98165871a4
    .quad 0x05c9b8ca89f12c26, 0x0194160fa9b9ac4f, 0x6a643d5a6879fa2c
    .quad 0x14665bdd8846e19d, 0xbb1d0d53af3ff6bf, 0x12c7e1c3b28962e5
    .quad 0x462bbeb03c12921a, 0xdc9af5fa0a274a17, 0x9a558ebde836ebed
    .quad 0x649ef8f11a4fae46, 0x8100e1652b3cdc62, 0x1862bd62c291dacb
    .quad 0x911429844e0d5f54, 0xd03f51a3516bb233, 0x3d587e5640536e66
    .quad 0xfa86d2a3a9a73482, 0xa90ed5adf1ed5537, 0x149c9c326a5e7393
    .quad 0x93e09572f7c4cd24, 0x364e929076795091, 0x8569467e68af51b5
    .quad 0xa47da89439f5340f, 0xf4fa918082e44d64, 0x0ad52ba3e6695a79
    .quad 0x65a572b0d7a7d950, 0xe25c2d8183473a19, 0xc2fcebe7cb877dbd
    .quad 0x05b2d36c769a89b0, 0xba12961be86e9efb, 0x07eb1b29c1dfde1f
    .quad 0xa5310a31111bbcdd, 0xa14ac0f5da148982, 0xf9ad9cc95423d2e9
    .quad 0xaa6ec095283ee4a7, 0xcf5b1f022e1c9107, 0x01fddf5aed881793
    .quad 0x590b62c7ff8a513f, 0x314b4ce372cacefd, 0x6bef32ce94b8a800
    .quad 0x6ddf84a095713d5f, 0x64eace4cb0982191, 0x0386213c651b888d
    .quad 0x5c57fd95bfafbdbb, 0x28a359a65e541707, 0x3983ceb4f6360b6d
    .quad 0xafe19ff6f97e6d53, 0xb3468f4550192bf7, 0x0bb6cde49d8ba257
    .quad 0x13d942922a5cf63a, 0x357e33e36e261e7d, 0xcf05a27c8456088d
    .quad 0x0000bd1de7ba50f0, 0x83d0c7532f8c1fde, 0x13f70bf38bbf2905
    .quad 0x99c2555fa542493f, 0xfe7f53cc4874f878, 0x5df0608b8f97608a
    .quad 0x14e03832052b49c8, 0x706326a6957dd5a4, 0x0a8dadd9c2414555
    .quad 0x2b567ff3e2837267, 0x1d4d9e57b958a767, 0xce028fea04bd7373
    .quad 0xcc31a30a0b6cd3df, 0x7d7b18a682692693, 0x0d300744d42a0310
.globl SYM(mako_bls_iso11_yden)
SYM(mako_bls_iso11_yden):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x09319f2e39834935, 0x039e952cbdb05c21, 0x55ba77a9a2f76493
    .quad 0xfd04e3dfc6086467, 0xfb95832e7d78742e, 0x0ef9c24eccaf5e0e
    .quad 0x7ebd546ca1575ed2, 0xe47d5a981d081b55, 0x57b2b625b6d4ca21
    .quad 0xb0a1ba04228520cc, 0x98738983c2107ff3, 0x13dddbc4799d81d6
    .quad 0x101c10bf2744c10a, 0xbbf18d053a6a3154, 0xa0ecf39ef026f602
    .quad 0xfc009d4996dc5153, 0xb9000209d5bd08d3, 0x189e5fe4470cd73c
    .quad 0xc1769e6a7c385f1b, 0x79bc930deac01c03, 0x5461c75a23ede3b5
    .quad 0x6e20829e5c230c45, 0x828e0f1e772a53cd, 0x116aefa749127bff
    .quad 0xf727e09285fd8519, 0xdc9d55a83017897b, 0x7549d8bd057894ae
    .quad 0x178419613d90d8f8, 0xfce95ebdeb5b490a, 0x0467ffaef23fc49e
    .quad 0x7ee91fd449f6ac2e, 0xe5d5bd5cb9357a30, 0x773a8ca5196b1380
    .quad 0xd0fda172174ed023, 0x6cb95e0fa776aead, 0x0d22d5a40cec7cff
    .quad 0x7eb4ae92ec74d3a5, 0xc341b4aa9fac3497, 0x5be603899e907687
    .quad 0x03bfd9cca75cbdeb, 0x564c2935a96bfa93, 0x0ef3c33371e2fdb5
    .quad 0x4199f10e5b8be45b, 0xda64e495b1e87930, 0xcb353efe9b33e4ff
    .quad 0x9e9efb24aa6424c6, 0xf08d33680a237465, 0x0d3378023e4c7406
    .quad 0x9abc11eb5fadeff4, 0x32dca50a885728f0, 0xfb1fa3721569734c
    .quad 0xc4b76271ea6506b3, 0xd466a75599ce728e, 0x0c81d4645f4cb6ed
    .quad 0xc66ef6efeeb5c7e8, 0x9824c289dd72bb55, 0x71b1a4d2f119981d
    .quad 0x104fc1aafb0919cc, 0x0e49df01d942a628, 0x096c3a09773272d4
    .quad 0x31c7912ea267eec6, 0x1dbf6f1c5fcdb700, 0xd30d4fe3ba86fdb1
    .quad 0x3cae528fbee9a2a4, 0xb1cce69b6aa9ad9a, 0x044393bb632d94fb
    .quad 0xf27bf8ef3b75a386, 0x898b367476c9073f, 0x24482e6b8c2f4e5f
    .quad 0xc8e0bbd6fe110806, 0x59b0c17f7631448a, 0x11037cd58b3dbfbd
    .quad 0x2be9b66df470059c, 0x24a2c159a3d36742, 0x115dbe7ad10c2a37
    .quad 0xb6634a652ee5884d, 0x04fe8bb2b8d81af4, 0x01c2a7a256fe9c41
    .quad 0x616a3c4f5535b9fb, 0x6f5f037395dbd911, 0xf25f4cc5e35c65da
    .quad 0x3e50dffea3c62658, 0x6a33dca523560776, 0x0fadeff77b6bfe3e
    .quad 0xeb6c359d47e52b1c, 0x18ef5f8a10634d60, 0xddfa71a0889d5b7e
    .quad 0x723e71dcc5fc1323, 0x52f45700b70d5c69, 0x0a8b981ee47691f1
.globl SYM(mako_bls_map2_a)
SYM(mako_bls_map2_a):
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0xe53a000003135242, 0x01080c0fdef80285, 0xe7889edbe340f6bd
    .quad 0x0b51375126310601, 0x02d6985717c744ab, 0x1220b4e979ea5467
.globl SYM(mako_bls_map2_b)
SYM(mako_bls_map2_b):
    .quad 0x22ea00000cf89db2, 0x6ec832df71380aa4, 0x6e1b94403db5a66e
    .quad 0x75bf3c53a79473ba, 0x3dd3a569412c0a34, 0x125cdb5e74dc4fd1
    .quad 0x22ea00000cf89db2, 0x6ec832df71380aa4, 0x6e1b94403db5a66e
    .quad 0x75bf3c53a79473ba, 0x3dd3a569412c0a34, 0x125cdb5e74dc4fd1
.globl SYM(mako_bls_map2_z)
SYM(mako_bls_map2_z):
    .quad 0x87ebfffffff9555c, 0x656fffe5da8ffffa, 0x0fd0749345d33ad2
    .quad 0xd951e663066576f4, 0xde291a3d41e980d3, 0x0815664c7dfe040d
    .quad 0x43f5fffffffcaaae, 0x32b7fff2ed47fffd, 0x07e83a49a2e99d69
    .quad 0xeca8f3318332bb7a, 0xef148d1ea0f4c069, 0x040ab3263eff0206
.globl SYM(mako_bls_map2_az)
SYM(mako_bls_map2_az):
    .quad 0xe53a000003135242, 0x01080c0fdef80285, 0xe7889edbe340f6bd
    .quad 0x0b51375126310601, 0x02d6985717c744ab, 0x1220b4e979ea5467
    .quad 0xa989fffff9d8b0d2, 0x3b47e7dda4b7faf3, 0xff50678a26dffece
    .quad 0xb24c28679aa8197a, 0x908a1ebe5708d058, 0x0fc0ba017f2b2466
.globl SYM(mako_bls_fp2_one)
SYM(mako_bls_fp2_one):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
.globl SYM(mako_bls_iso3_xnum)
SYM(mako_bls_iso3_xnum):
    .quad 0x40aac71c71c725ed, 0x190955557a84e38e, 0xd817050a8f41abc3
    .quad 0xd86485d4c87f6fb1, 0x696eb479f885d059, 0x198e1a74328002d2
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0a0c5555555971c3, 0xdb0c00101f9eaaae, 0xb1fb2f941d797997
    .quad 0xd3960742ef416e1c, 0xb70040e2c20556f4, 0x149d7861e581393b
    .quad 0xaff2aaaaaaa638e8, 0x439fffee91b55551, 0xb535a30cd9377c8c
    .quad 0x90e144420443a4a2, 0x941b66d3814655e2, 0x0563998853fead5e
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x5fe55555554c71d0, 0x873fffdd236aaaa3, 0x6a6b4619b26ef918
    .quad 0x21c2888408874945, 0x2836cda7028cabc5, 0x0ac73310a7fd5abd
    .quad 0x47f671c71ce05e62, 0x06dd57071206393e, 0x7c80cd2af3fd71a2
    .quad 0x048103ea9e6cd062, 0xc54516acc8d037f6, 0x13808f550920ea41
    .quad 0x47f671c71ce05e62, 0x06dd57071206393e, 0x7c80cd2af3fd71a2
    .quad 0x048103ea9e6cd062, 0xc54516acc8d037f6, 0x13808f550920ea41
.globl SYM(mako_bls_iso3_xden)
SYM(mako_bls_iso3_xden):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x447600000027552e, 0xdcb8009a43480020, 0x6f7ee9ce4a6e8b59
    .quad 0xb10330b7c0a95bc6, 0x6140b1fcfb1e54b7, 0x0381be097f0bb4e1
    .quad 0x7588ffffffd8557d, 0x41f3ff646e0bffdf, 0xf7b1e8d2ac426aca
    .quad 0xb3741acd32dbb6f8, 0xe9daf5b9482d581f, 0x167f53e0ba7431b8
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x1f3affffff13ab97, 0xf25bfc611da3ff3e, 0xca3757cb3819b208
    .quad 0x3e6427366f8cec18, 0x03977bc86095b089, 0x04f69db13f39a952
.globl SYM(mako_bls_iso3_ynum)
SYM(mako_bls_iso3_ynum):
    .quad 0xa470bda12f67f35c, 0xc0fe38e23327b425, 0xc9d3d0f2c6f0678d
    .quad 0x1c55c9935b5a982e, 0x27f6c0e2f0746764, 0x117c5e6e28aa9054
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0xd7f9555555531c74, 0x21cffff748daaaa8, 0x5a9ad1866c9bbe46
    .quad 0x4870a2210221d251, 0x4a0db369c0a32af1, 0x02b1ccc429ff56af
    .quad 0xe205aaaaaaac8e37, 0xfcdc000768795556, 0x0c96011a8a1537dd
    .quad 0x1c06a963f163406e, 0x010df44c82a881e6, 0x174f45260f808feb
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0xbf0a71c71c91b406, 0x4d6d55d28b7638fd, 0x9d82f98e5f205aee
    .quad 0xa27aa27b1d1a18d5, 0x02c3b2b2d2938e86, 0x0c7d13420b09807f
    .quad 0x96d8f684bdfc77be, 0xb530e4f43b66d0e2, 0x184a88ff379652fd
    .quad 0x57cb23ecfae804e1, 0x0fd2e39eada3eba9, 0x08c8055e31c5d5c3
    .quad 0x96d8f684bdfc77be, 0xb530e4f43b66d0e2, 0x184a88ff379652fd
    .quad 0x57cb23ecfae804e1, 0x0fd2e39eada3eba9, 0x08c8055e31c5d5c3
.globl SYM(mako_bls_iso3_yden)
SYM(mako_bls_iso3_yden):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x66b10000003affc5, 0xcb1400e764ec0030, 0xa73e5eb56fa5d106
    .quad 0x8984c913a0fe09a9, 0x11e10afb78ad7f13, 0x05429d0e3e918f52
    .quad 0x534dffffffc4aae6, 0x5397ff174c67ffcf, 0xbff273eb870b251d
    .quad 0xdaf2827152870915, 0x393a9cbaca9e2dc3, 0x14be74dbfaee5748
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x5db0fffffd3b02c5, 0xd713f52358ebfdba, 0x5ea60761a84d161a
    .quad 0xbb2c75a34ea6c44a, 0x0ac6735921c1119b, 0x0ee3d913bdacfbf6
    .quad 0x0162fffffa765adf, 0x8f7bea480083fb75, 0x561b3c2259e93611
    .quad 0x11e19fc1a9c875d5, 0xca713efc00367660, 0x03c6a03d41da1151
    .quad 0x0162fffffa765adf, 0x8f7bea480083fb75, 0x561b3c2259e93611
    .quad 0x11e19fc1a9c875d5, 0xca713efc00367660, 0x03c6a03d41da1151

.text

/* u64 mako_bls_fp_sgn0(const BlsFp *a) -> LSB of canonical F_p integer. */
FN_BEGIN mako_bls_fp_sgn0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* tmp=#16(48) */
    mov     x1, x0
    add     x0, sp, #16
    bl      SYM(mako_bls_fp_from_mont)
    ldr     x0, [sp, #16]
    and     x0, x0, #1
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bls_fp_sgn0

/* u64 mako_bls_fp2_sgn0(const BlsFp2 *a) -> sgn0(a.c0) | (is_zero(a.c0) & sgn0(a.c1)). */
FN_BEGIN mako_bls_fp2_sgn0
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0

    bl      SYM(mako_bls_fp_sgn0)
    mov     x20, x0
    mov     x0, x19
    bl      SYM(mako_bls_fp_is_zero)
    mov     x21, x0
    add     x0, x19, #48
    bl      SYM(mako_bls_fp_sgn0)
    and     x0, x0, x21
    orr     x0, x0, x20

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_sgn0

/* void mako_bls_fp_horner(BlsFp *dst, const BlsFp *x, const BlsFp *coeffs, u64 count).
 * coeffs[0] is leading coefficient; count >= 1. Alias-safe. */
FN_BEGIN mako_bls_fp_horner
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    sub     x22, x22, #1
    add     x21, x21, #48

.Lfph_loop:
    cbz     x22, .Lfph_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_bls_fp_add)
    add     x21, x21, #48
    b       .Lfph_loop

.Lfph_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bls_fp_horner

/* void mako_bls_fp2_horner(BlsFp2 *dst, const BlsFp2 *x, const BlsFp2 *coeffs, u64 count). */
FN_BEGIN mako_bls_fp2_horner
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    sub     x22, x22, #1
    add     x21, x21, #96

.Lfp2h_loop:
    cbz     x22, .Lfp2h_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_bls_fp2_add)
    add     x21, x21, #96
    b       .Lfp2h_loop

.Lfp2h_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bls_fp2_horner

/* u64 mako_bls_fp2_sqrt_real(BlsFp2 *dst, const BlsFp *a0) -> always 1 (F_p2 sqrt of a0+0u). */
FN_BEGIN mako_bls_fp2_sqrt_real
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* neg=#48(48), sr=#96(48) */
    mov     x19, x0
    mov     x20, x1

    mov     x0, x19
    mov     x1, #96
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqrt)
    cbnz    x0, .Lsq2r_pos

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp_neg)
    add     x0, x19, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_fp_sqrt)
    b       .Lsq2r_ret

.Lsq2r_pos:
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

.Lsq2r_ret:
    mov     x0, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp2_sqrt_real

/* u64 mako_bls_fp2_sqrt(BlsFp2 *dst, const BlsFp2 *a) -> 1 iff a is QR in F_p2. */
FN_BEGIN mako_bls_fp2_sqrt
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* t0=#48(48), t1=#96(48), d=#144(48), al=#192(48), s1=#240(48), be=#288(48),
     * s2=#336(48), x0=#384(48) */
    mov     x19, x0
    mov     x20, x1

    add     x0, x20, #48
    bl      SYM(mako_bls_fp_is_zero)
    cbz     x0, .Lsq2_gen
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqrt_real)
    b       .Lsq2_done

.Lsq2_gen:
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #96
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_add)               /* N = a0^2 + a1^2 */

    add     x0, sp, #144
    add     x1, sp, #48
    bl      SYM(mako_bls_fp_sqrt)              /* d = sqrt(N) */
    cbz     x0, .Lsq2_done

    add     x0, sp, #192
    mov     x1, x20
    add     x2, sp, #144
    bl      SYM(mako_bls_fp_add)               /* a0 + d */
    add     x0, sp, #192
    add     x1, sp, #192
    ADR_PAGE(x2, SYM(mako_bls_inv2))
    ADD_PAGEOFF(x2, SYM(mako_bls_inv2))
    bl      SYM(mako_bls_fp_mul)               /* alpha = (a0 + d) / 2 */

    add     x0, sp, #288
    mov     x1, x20
    add     x2, sp, #144
    bl      SYM(mako_bls_fp_sub)               /* a0 - d */
    add     x0, sp, #288
    add     x1, sp, #288
    ADR_PAGE(x2, SYM(mako_bls_inv2))
    ADD_PAGEOFF(x2, SYM(mako_bls_inv2))
    bl      SYM(mako_bls_fp_mul)               /* beta = (a0 - d) / 2 */

    add     x0, sp, #240
    add     x1, sp, #192
    bl      SYM(mako_bls_fp_sqrt)
    mov     x21, x0
    add     x0, sp, #336
    add     x1, sp, #288
    bl      SYM(mako_bls_fp_sqrt)
    add     x0, sp, #384
    add     x1, sp, #336
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #384
    add     x1, sp, #240
    mov     x2, x21
    bl      SYM(mako_bls_fp_cmov)              /* x0 = ok1 ? s1 : s2 */

    add     x0, sp, #48
    add     x1, sp, #384
    add     x2, sp, #384
    bl      SYM(mako_bls_fp_add)               /* 2*x0 */
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_fp_inv)               /* inv(2*x0) */
    add     x0, x19, #48
    add     x1, x20, #48
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)               /* x1 = a1 * inv(2*x0) */
    mov     x0, x19
    add     x1, sp, #384
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #1

.Lsq2_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_bls_fp2_sqrt

/* void mako_bls_swu_g1_rhs(BlsFp *dst, const BlsFp *x): dst = x^3 + A1*x + B1. */
FN_BEGIN mako_bls_swu_g1_rhs
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#48(48), t1=#96(48) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp_mul)               /* x^3 */
    add     x0, sp, #96
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_map1_a))
    ADD_PAGEOFF(x2, SYM(mako_bls_map1_a))
    bl      SYM(mako_bls_fp_mul)               /* A1*x */
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_map1_b))
    ADD_PAGEOFF(x2, SYM(mako_bls_map1_b))
    bl      SYM(mako_bls_fp_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_swu_g1_rhs

/* void mako_bls_swu_g1_x1(BlsFp *x1, BlsFp *tv1, const BlsFp *u):
 * tv1 = Z1*u^2; tv2 = tv1^2 + tv1; x1 = B1*(tv2+1) / (-A1*tv2 or A1*Z1). */
FN_BEGIN mako_bls_swu_g1_x1
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* tv2=#48(48), xd=#96(48), num=#144(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bls_fp_sqr)
    mov     x0, x20
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_map1_z))
    ADD_PAGEOFF(x2, SYM(mako_bls_map1_z))
    bl      SYM(mako_bls_fp_mul)               /* tv1 = Z1*u^2 */

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp_add)               /* tv2 = tv1^2 + tv1 */

    add     x0, sp, #144
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_r1))
    ADD_PAGEOFF(x2, SYM(mako_bls_r1))
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #144
    add     x1, sp, #144
    ADR_PAGE(x2, SYM(mako_bls_map1_b))
    ADD_PAGEOFF(x2, SYM(mako_bls_map1_b))
    bl      SYM(mako_bls_fp_mul)               /* num = B1*(tv2+1) */

    add     x0, sp, #96
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_map1_a))
    ADD_PAGEOFF(x2, SYM(mako_bls_map1_a))
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_neg)               /* -A1*tv2 */
    add     x0, sp, #48
    bl      SYM(mako_bls_fp_is_zero)
    mov     x2, x0
    add     x0, sp, #96
    ADR_PAGE(x1, SYM(mako_bls_map1_az))
    ADD_PAGEOFF(x1, SYM(mako_bls_map1_az))
    bl      SYM(mako_bls_fp_cmov)

    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_inv)
    mov     x0, x19
    add     x1, sp, #144
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)               /* x1 = num / xd */

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bls_swu_g1_x1

/* void mako_bls_swu_g1(BlsFp *xp, BlsFp *yp, const BlsFp *u):
 * Simplified SWU onto E'_1 with sgn0(yp) == sgn0(u). */
FN_BEGIN mako_bls_swu_g1
    stp     x29, x30, [sp, #-400]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tv1=#64(48), x1=#112(48), gx1=#160(48), y1=#208(48), x2=#256(48),
     * gx2=#304(48), y2=#352(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #112
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_bls_swu_g1_x1)

    add     x0, sp, #160
    add     x1, sp, #112
    bl      SYM(mako_bls_swu_g1_rhs)
    add     x0, sp, #208
    add     x1, sp, #160
    bl      SYM(mako_bls_fp_sqrt)
    mov     x22, x0

    add     x0, sp, #256
    add     x1, sp, #64
    add     x2, sp, #112
    bl      SYM(mako_bls_fp_mul)               /* x2 = tv1 * x1 */
    add     x0, sp, #304
    add     x1, sp, #256
    bl      SYM(mako_bls_swu_g1_rhs)
    add     x0, sp, #352
    add     x1, sp, #304
    bl      SYM(mako_bls_fp_sqrt)

    add     x0, sp, #256
    add     x1, sp, #112
    mov     x2, x22
    bl      SYM(mako_bls_fp_cmov)
    add     x0, sp, #352
    add     x1, sp, #208
    mov     x2, x22
    bl      SYM(mako_bls_fp_cmov)

    mov     x0, x21
    bl      SYM(mako_bls_fp_sgn0)
    mov     x22, x0
    add     x0, sp, #352
    bl      SYM(mako_bls_fp_sgn0)
    eor     x22, x22, x0
    add     x0, sp, #208
    add     x1, sp, #352
    bl      SYM(mako_bls_fp_neg)
    add     x0, sp, #352
    add     x1, sp, #208
    mov     x2, x22
    bl      SYM(mako_bls_fp_cmov)

    mov     x0, x19
    add     x1, sp, #256
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x20
    add     x1, sp, #352
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #400
    ret
FN_END mako_bls_swu_g1

/* void mako_bls_iso11_g1(BlsG1Jac *dst, const BlsFp *xp, const BlsFp *yp):
 * 11-isogeny E'_1 -> E_1 in Jacobian coordinates (zero inversions; kernel -> Z=0). */
FN_BEGIN mako_bls_iso11_g1
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* xn=#48(48), xd=#96(48), yn=#144(48), yd=#192(48), xd2=#240(48),
     * yd2=#288(48), tmp=#336(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso11_xnum))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso11_xnum))
    mov     x3, #12
    bl      SYM(mako_bls_fp_horner)

    add     x0, sp, #96
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso11_xden))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso11_xden))
    mov     x3, #11
    bl      SYM(mako_bls_fp_horner)

    add     x0, sp, #144
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso11_ynum))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso11_ynum))
    mov     x3, #16
    bl      SYM(mako_bls_fp_horner)
    add     x0, sp, #144
    add     x1, sp, #144
    mov     x2, x21
    bl      SYM(mako_bls_fp_mul)               /* yn *= yp */

    add     x0, sp, #192
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso11_yden))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso11_yden))
    mov     x3, #16
    bl      SYM(mako_bls_fp_horner)

    add     x0, sp, #240
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_sqr)               /* xd^2 */
    add     x0, sp, #288
    add     x1, sp, #192
    bl      SYM(mako_bls_fp_sqr)               /* yd^2 */

    add     x0, sp, #336
    add     x1, sp, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)               /* xn*xd */
    mov     x0, x19
    add     x1, sp, #336
    add     x2, sp, #288
    bl      SYM(mako_bls_fp_mul)               /* X = xn*xd*yd^2 */

    add     x0, sp, #336
    add     x1, sp, #240
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)               /* xd^3 */
    add     x0, sp, #336
    add     x1, sp, #336
    add     x2, sp, #288
    bl      SYM(mako_bls_fp_mul)               /* xd^3*yd^2 */
    add     x0, x19, #48
    add     x1, sp, #144
    add     x2, sp, #336
    bl      SYM(mako_bls_fp_mul)               /* Y = yn*xd^3*yd^2 */

    add     x0, x19, #96
    add     x1, sp, #96
    add     x2, sp, #192
    bl      SYM(mako_bls_fp_mul)               /* Z = xd*yd */

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
FN_END mako_bls_iso11_g1

/* void mako_bls_g1_clear_cofactor(BlsG1Jac *dst, const BlsG1Jac *P):
 * dst = [h1_eff]P where h1_eff = 1 - x = 0xd201000000010001. Alias-safe. */
FN_BEGIN mako_bls_g1_clear_cofactor
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(144), base=#208(144) */
    mov     x19, x0

    add     x0, sp, #208
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    add     x1, sp, #208
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)

    movz    x21, #0x0001
    movk    x21, #0x0001, lsl #16
    movk    x21, #0xd201, lsl #48
    mov     x22, #63
.Lg1cf_loop:
    cbz     x22, .Lg1cf_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_g1_double)
    lsr     x9, x21, x22
    tbz     x9, #0, .Lg1cf_loop
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #208
    bl      SYM(mako_bls_g1_add)
    b       .Lg1cf_loop

.Lg1cf_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_bls_g1_clear_cofactor

/* i64 mako_bls_map_fp_to_g1_precompile(u8 out[128], const u8 *in, u64 in_len). EIP-2537 0x10. */
FN_BEGIN mako_bls_map_fp_to_g1_precompile
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* u=#48(48), xp=#96(48), yp=#144(48), P=#192(144) */
    mov     x19, x0
    mov     x20, x1

    cmp     x2, #64
    b.ne    .Lm1_err
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp_from_pad64)
    cbz     x0, .Lm1_err

    add     x0, sp, #96
    add     x1, sp, #144
    add     x2, sp, #48
    bl      SYM(mako_bls_swu_g1)

    add     x0, sp, #192
    add     x1, sp, #96
    add     x2, sp, #144
    bl      SYM(mako_bls_iso11_g1)

    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_bls_g1_clear_cofactor)

    mov     x0, x19
    add     x1, sp, #192
    bl      SYM(mako_bls_g1_to_pad128)
    mov     x0, #MAKO_OK
    b       .Lm1_ret

.Lm1_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lm1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_map_fp_to_g1_precompile

/* void mako_bls_swu_g2_rhs(BlsFp2 *dst, const BlsFp2 *x): dst = x^3 + A2*x + B2. */
FN_BEGIN mako_bls_swu_g2_rhs
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#48(96), t1=#144(96) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #144
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_map2_a))
    ADD_PAGEOFF(x2, SYM(mako_bls_map2_a))
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_add)
    mov     x0, x19
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_map2_b))
    ADD_PAGEOFF(x2, SYM(mako_bls_map2_b))
    bl      SYM(mako_bls_fp2_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_bls_swu_g2_rhs

/* void mako_bls_swu_g2_x1(BlsFp2 *x1, BlsFp2 *tv1, const BlsFp2 *u). */
FN_BEGIN mako_bls_swu_g2_x1
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* tv2=#48(96), xd=#144(96), num=#240(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bls_fp2_sqr)
    mov     x0, x20
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_map2_z))
    ADD_PAGEOFF(x2, SYM(mako_bls_map2_z))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp2_add)

    add     x0, sp, #240
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_fp2_one))
    ADD_PAGEOFF(x2, SYM(mako_bls_fp2_one))
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #240
    add     x1, sp, #240
    ADR_PAGE(x2, SYM(mako_bls_map2_b))
    ADD_PAGEOFF(x2, SYM(mako_bls_map2_b))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #144
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_bls_map2_a))
    ADD_PAGEOFF(x2, SYM(mako_bls_map2_a))
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #144
    add     x1, sp, #144
    bl      SYM(mako_bls_fp2_neg)
    add     x0, sp, #48
    bl      SYM(mako_bls_fp2_is_zero)
    mov     x2, x0
    add     x0, sp, #144
    ADR_PAGE(x1, SYM(mako_bls_map2_az))
    ADD_PAGEOFF(x1, SYM(mako_bls_map2_az))
    bl      SYM(mako_bls_fp2_cmov)

    add     x0, sp, #144
    add     x1, sp, #144
    bl      SYM(mako_bls_fp2_inv)
    mov     x0, x19
    add     x1, sp, #240
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_mul)

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_swu_g2_x1

/* void mako_bls_swu_g2(BlsFp2 *xp, BlsFp2 *yp, const BlsFp2 *u). */
FN_BEGIN mako_bls_swu_g2
    sub     sp, sp, #736
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tv1=#64(96), x1=#160(96), gx1=#256(96), y1=#352(96), x2=#448(96),
     * gx2=#544(96), y2=#640(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #160
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_bls_swu_g2_x1)

    add     x0, sp, #256
    add     x1, sp, #160
    bl      SYM(mako_bls_swu_g2_rhs)
    add     x0, sp, #352
    add     x1, sp, #256
    bl      SYM(mako_bls_fp2_sqrt)
    mov     x22, x0

    add     x0, sp, #448
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #544
    add     x1, sp, #448
    bl      SYM(mako_bls_swu_g2_rhs)
    add     x0, sp, #640
    add     x1, sp, #544
    bl      SYM(mako_bls_fp2_sqrt)

    add     x0, sp, #448
    add     x1, sp, #160
    mov     x2, x22
    bl      SYM(mako_bls_fp2_cmov)
    add     x0, sp, #640
    add     x1, sp, #352
    mov     x2, x22
    bl      SYM(mako_bls_fp2_cmov)

    mov     x0, x21
    bl      SYM(mako_bls_fp2_sgn0)
    mov     x22, x0
    add     x0, sp, #640
    bl      SYM(mako_bls_fp2_sgn0)
    eor     x22, x22, x0
    add     x0, sp, #352
    add     x1, sp, #640
    bl      SYM(mako_bls_fp2_neg)
    add     x0, sp, #640
    add     x1, sp, #352
    mov     x2, x22
    bl      SYM(mako_bls_fp2_cmov)

    mov     x0, x19
    add     x1, sp, #448
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x20
    add     x1, sp, #640
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #736
    ret
FN_END mako_bls_swu_g2

/* void mako_bls_iso3_g2(BlsG2Jac *dst, const BlsFp2 *xp, const BlsFp2 *yp):
 * 3-isogeny E'_2 -> E_2 in Jacobian coordinates (zero inversions; kernel -> Z=0). */
FN_BEGIN mako_bls_iso3_g2
    sub     sp, sp, #736
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* xn=#64(96), xd=#160(96), yn=#256(96), yd=#352(96), xd2=#448(96),
     * yd2=#544(96), tmp=#640(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso3_xnum))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso3_xnum))
    mov     x3, #4
    bl      SYM(mako_bls_fp2_horner)

    add     x0, sp, #160
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso3_xden))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso3_xden))
    mov     x3, #3
    bl      SYM(mako_bls_fp2_horner)

    add     x0, sp, #256
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso3_ynum))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso3_ynum))
    mov     x3, #4
    bl      SYM(mako_bls_fp2_horner)
    add     x0, sp, #256
    add     x1, sp, #256
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #352
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_bls_iso3_yden))
    ADD_PAGEOFF(x2, SYM(mako_bls_iso3_yden))
    mov     x3, #4
    bl      SYM(mako_bls_fp2_horner)

    add     x0, sp, #448
    add     x1, sp, #160
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #544
    add     x1, sp, #352
    bl      SYM(mako_bls_fp2_sqr)

    add     x0, sp, #640
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_mul)
    mov     x0, x19
    add     x1, sp, #640
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_mul)              /* X = xn*xd*yd^2 */

    add     x0, sp, #640
    add     x1, sp, #448
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #640
    add     x1, sp, #640
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, sp, #256
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_mul)              /* Y = yn*xd^3*yd^2 */

    add     x0, x19, #192
    add     x1, sp, #160
    add     x2, sp, #352
    bl      SYM(mako_bls_fp2_mul)              /* Z = xd*yd */

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #736
    ret
FN_END mako_bls_iso3_g2

/* void mako_bls_g2_psi_jac(BlsG2Jac *dst, const BlsG2Jac *P): Jacobian psi(X,Y,Z). */
FN_BEGIN mako_bls_g2_psi_jac
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    bl      SYM(mako_bls_g2_psi)
    add     x0, x19, #192
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_conj)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_g2_psi_jac

/* void mako_bls_g2_clear_cofactor(BlsG2Jac *dst, const BlsG2Jac *P):
 * Budroni-Pintore fast map: [x^2-x-1]P + [x-1]psi(P) + psi^2(2*P) == [h2_eff]P. Alias-safe. */
FN_BEGIN mako_bls_g2_clear_cofactor
    sub     sp, sp, #1504
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Pc=#64(288), negP=#352(288), t1=#640(288), t2=#928(288), acc=#1216(288) */
    mov     x19, x0

    add     x0, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #352
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bls_fp2_neg)              /* negP = -P */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_mul_x_abs)
    add     x0, sp, #736
    add     x1, sp, #736
    bl      SYM(mako_bls_fp2_neg)              /* t1 = [x]P */

    add     x0, sp, #928
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_psi_jac)           /* t2 = psi(P) */

    add     x0, sp, #1216
    add     x1, sp, #640
    add     x2, sp, #352
    bl      SYM(mako_bls_g2_add)               /* [x - 1]P */
    add     x0, sp, #1216
    add     x1, sp, #1216
    add     x2, sp, #928
    bl      SYM(mako_bls_g2_add)               /* [x - 1]P + psi(P) */

    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bls_g2_mul_x_abs)
    add     x0, sp, #1312
    add     x1, sp, #1312
    bl      SYM(mako_bls_fp2_neg)              /* [x^2 - x]P + [x]psi(P) */

    add     x0, sp, #1216
    add     x1, sp, #1216
    add     x2, sp, #352
    bl      SYM(mako_bls_g2_add)               /* - P */
    add     x0, sp, #1024
    add     x1, sp, #1024
    bl      SYM(mako_bls_fp2_neg)              /* t2 = -psi(P) */
    add     x0, sp, #1216
    add     x1, sp, #1216
    add     x2, sp, #928
    bl      SYM(mako_bls_g2_add)               /* - psi(P) */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_double)            /* 2*P */
    add     x0, sp, #640
    add     x1, sp, #640
    bl      SYM(mako_bls_g2_psi_jac)           /* psi(2*P) */
    add     x0, sp, #640
    add     x1, sp, #640
    bl      SYM(mako_bls_g2_psi_jac)           /* psi^2(2*P) */

    mov     x0, x19
    add     x1, sp, #1216
    add     x2, sp, #640
    bl      SYM(mako_bls_g2_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1504
    ret
FN_END mako_bls_g2_clear_cofactor

/* i64 mako_bls_map_fp2_to_g2_precompile(u8 out[256], const u8 *in, u64 in_len). EIP-2537 0x11. */
FN_BEGIN mako_bls_map_fp2_to_g2_precompile
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* u=#64(96), xp=#160(96), yp=#256(96), Q=#352(288) */
    mov     x19, x0
    mov     x20, x1

    cmp     x2, #128
    b.ne    .Lm2_err
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bls_fp2_from_pad128)
    cbz     x0, .Lm2_err

    add     x0, sp, #160
    add     x1, sp, #256
    add     x2, sp, #64
    bl      SYM(mako_bls_swu_g2)

    add     x0, sp, #352
    add     x1, sp, #160
    add     x2, sp, #256
    bl      SYM(mako_bls_iso3_g2)

    add     x0, sp, #352
    add     x1, sp, #352
    bl      SYM(mako_bls_g2_clear_cofactor)

    mov     x0, x19
    add     x1, sp, #352
    bl      SYM(mako_bls_g2_to_pad256)
    mov     x0, #MAKO_OK
    b       .Lm2_ret

.Lm2_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lm2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bls_map_fp2_to_g2_precompile
