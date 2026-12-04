"""Formal Z3 specifications for src/utilities/net/identify.S (15 functions)."""
from __future__ import annotations

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_FULL = -14

PB_WT_BYTES = 2
IDENT_KT_ED25519 = 1
IDENT_KT_SECP256K1 = 2
IDENT_ED25519_KEY_LEN = 32
IDENT_SECP256K1_KEY_LEN = 33
IDENT_MAX_PK_LEN = 512
IDENT_MAX_STR_LEN = 128
IDENT_MAX_MSG_LEN = 8192
IDENT_MAX_ADDRS = 4
IDENT_MAX_PROTOS = 8
IDENT_NUM_ADDRS = 80
IDENT_NUM_PROTOS = 88
IDENT_SIZE = 288

B0 = 0x50000000
B1 = 0x60000000
B2 = 0x70000000
B3 = 0x80000000
B4 = 0x90000000


def _stub(st, target, obs):
    tag = f"{target}_{st.pc:x}_{len(obs)}"
    if target in ("mako_bufio_copy", "mako_sha256", "mako_ident_zero"):
        clobber_caller_saved(st, tag)
        return True
    if target in ("mako_msel_bytes_eq", "mako_ident_has_protocol"):
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"b_{tag}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return True
    if target == "mako_gsub_pb_write_bytes_field":
        cap = st.regs[4]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"wbf_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(2)), z3.ULE(rc, cap), z3.ULE(rc, bv64(IDENT_MAX_MSG_LEN))),
                rc == bv64(MAKO_ERR_BOUNDS),
                rc == bv64(MAKO_ERR_INVALID),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_gsub_pb_read_field":
        src = st.regs[0]
        ln = st.regs[1]
        pos = st.regs[2]
        out = st.regs[3]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"rf_rc_{tag}", 64)
        fn = z3.BitVec(f"rf_fn_{tag}", 64)
        wt = z3.BitVec(f"rf_wt_{tag}", 64)
        vp = z3.BitVec(f"rf_vp_{tag}", 64)
        bl = z3.BitVec(f"rf_bl_{tag}", 64)
        ok = z3.And(z3.UGT(rc, pos), z3.ULE(rc, ln))
        st.path_conds.append(z3.Or(ok, rc == bv64(MAKO_ERR_INVALID), rc == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(
            z3.Implies(
                ok,
                z3.And(
                    z3.UGE(fn, bv64(1)),
                    z3.ULE(bl, ln),
                    z3.Implies(
                        wt == bv64(PB_WT_BYTES),
                        z3.And(
                            z3.UGE(vp, src),
                            z3.ULE(vp - src, ln),
                            z3.ULE(vp - src + bl, ln),
                        ),
                    ),
                ),
            )
        )
        st.mem = store_le(st.mem, out, fn, 8)
        st.mem = store_le(st.mem, out + bv64(8), wt, 8)
        st.mem = store_le(st.mem, out + bv64(16), vp, 8)
        st.mem = store_le(st.mem, out + bv64(24), bl, 8)
        st.regs[0] = rc
        return True
    if target in ("mako_ident_encode_hdr", "mako_ident_encode_lists"):
        cap = st.regs[2]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"ie_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.ULE(rc, cap),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_ident_apply_field":
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"af_{tag}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = rc
        return True
    return False


# 1. mako_ident_zero
register_spec(
    ProofSpec(
        name="mako_ident_zero",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=True)
        ),
        precond=lambda s: s.regs[0] == bv64(B0),
        loops=(
            LoopInvariant(
                label=".Lidzr_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[1], bv64(IDENT_SIZE // 16)),
                ),
                variant=lambda e, st: bv64(IDENT_SIZE // 16) - st.regs[1],
            ),
        ),
        postcond=lambda e, r: z3.BoolVal(True),
    )
)

# 2. mako_ident_pubkey_encode
register_spec(
    ProofSpec(
        name="mako_ident_pubkey_encode",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("key", bv64(B0), bv64(64), writable=False),
                MemRegion("dst", bv64(B1), bv64(128), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[1] == bv64(B0), s.regs[3] == bv64(B1), z3.ULE(s.regs[4], bv64(128))
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(r.regs[0] == bv64(36), z3.ULE(bv64(36), e.regs[4])),
            z3.And(r.regs[0] == bv64(37), z3.ULE(bv64(37), e.regs[4])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 3. mako_ident_pubkey_decode
register_spec(
    ProofSpec(
        name="mako_ident_pubkey_decode",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("buf", bv64(B0), bv64(IDENT_MAX_PK_LEN), writable=False),
                MemRegion("type_out", bv64(B1), bv64(8), writable=True),
                MemRegion("key_out", bv64(B2), bv64(8), writable=True),
                MemRegion("klen_out", bv64(B3), bv64(8), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            s.regs[3] == bv64(B2),
            s.regs[4] == bv64(B3),
        ),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lidpkd_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(128),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    st.regs[23] == e.regs[4],
                    z3.ULE(st.regs[24], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(IDENT_MAX_PK_LEN)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                    load_le(st.mem, st.sp + bv64(80), 8) == e.regs[27],
                    load_le(st.mem, st.sp + bv64(88), 8) == e.regs[28],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[24],
            ),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_OK),
                z3.Or(
                    z3.And(
                        load_le(r.mem, e.regs[2], 8) == bv64(IDENT_KT_ED25519),
                        load_le(r.mem, e.regs[4], 8) == bv64(IDENT_ED25519_KEY_LEN),
                    ),
                    z3.And(
                        load_le(r.mem, e.regs[2], 8) == bv64(IDENT_KT_SECP256K1),
                        load_le(r.mem, e.regs[4], 8) == bv64(IDENT_SECP256K1_KEY_LEN),
                    ),
                ),
            ),
        ),
    )
)

# 4. mako_ident_peer_id_from_pubkey
register_spec(
    ProofSpec(
        name="mako_ident_peer_id_from_pubkey",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("pk", bv64(B0), bv64(IDENT_MAX_PK_LEN), writable=False),
                MemRegion("dst", bv64(B1), bv64(64), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), s.regs[2] == bv64(B1), z3.ULE(s.regs[3], bv64(64))
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(3)),
                z3.ULE(r.regs[0], bv64(44)),
                z3.ULE(r.regs[0], e.regs[3]),
            ),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 5. mako_ident_init_default
register_spec(
    ProofSpec(
        name="mako_ident_init_default",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=True)
        ),
        precond=lambda s: s.regs[0] == bv64(B0),
        call_handler=_stub,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_OK),
                z3.And(
                    load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(10),
                    load_le(r.mem, e.regs[0] + bv64(56), 8) == bv64(10),
                ),
            ),
        ),
    )
)

# 6. mako_ident_add_listen_addr
register_spec(
    ProofSpec(
        name="mako_ident_add_listen_addr",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=True)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            z3.ULE(load_le(s.mem, bv64(B0 + IDENT_NUM_ADDRS), 8), bv64(IDENT_MAX_ADDRS)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(MAKO_OK),
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                r.regs[0] == bv64(MAKO_ERR_FULL),
            ),
            z3.ULE(load_le(r.mem, bv64(B0 + IDENT_NUM_ADDRS), 8), bv64(IDENT_MAX_ADDRS)),
        ),
    )
)

# 7. mako_ident_add_protocol
register_spec(
    ProofSpec(
        name="mako_ident_add_protocol",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=True)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            z3.ULE(load_le(s.mem, bv64(B0 + IDENT_NUM_PROTOS), 8), bv64(IDENT_MAX_PROTOS)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(MAKO_OK),
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                r.regs[0] == bv64(MAKO_ERR_FULL),
            ),
            z3.ULE(load_le(r.mem, bv64(B0 + IDENT_NUM_PROTOS), 8), bv64(IDENT_MAX_PROTOS)),
        ),
    )
)

# 8. mako_ident_encode_hdr
register_spec(
    ProofSpec(
        name="mako_ident_encode_hdr",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False),
                MemRegion("dst", bv64(B1), bv64(IDENT_MAX_MSG_LEN), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), s.regs[1] == bv64(B1), z3.ULE(s.regs[2], bv64(IDENT_MAX_MSG_LEN))
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[2]),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 9. mako_ident_encode_lists
register_spec(
    ProofSpec(
        name="mako_ident_encode_lists",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False),
                MemRegion("dst", bv64(B1), bv64(IDENT_MAX_MSG_LEN), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), s.regs[1] == bv64(B1), z3.ULE(s.regs[2], bv64(IDENT_MAX_MSG_LEN))
        ),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lidel_addrs",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(80),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[2]),
                    z3.ULE(e.regs[2], bv64(IDENT_MAX_MSG_LEN)),
                    z3.ULE(st.regs[23], bv64(IDENT_MAX_ADDRS)),
                    z3.ULE(st.regs[24], bv64(IDENT_MAX_PROTOS)),
                    z3.ULE(st.regs[25], st.regs[23]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                ),
                variant=lambda e, st: st.regs[23] - st.regs[25],
            ),
            LoopInvariant(
                label=".Lidel_protos",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(80),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[2]),
                    z3.ULE(e.regs[2], bv64(IDENT_MAX_MSG_LEN)),
                    z3.ULE(st.regs[24], bv64(IDENT_MAX_PROTOS)),
                    z3.ULE(st.regs[25], st.regs[24]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                ),
                variant=lambda e, st: st.regs[24] - st.regs[25],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[2]),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 10. mako_ident_encode
register_spec(
    ProofSpec(
        name="mako_ident_encode",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False),
                MemRegion("dst", bv64(B1), bv64(IDENT_MAX_MSG_LEN), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), s.regs[1] == bv64(B1), z3.ULE(s.regs[2], bv64(IDENT_MAX_MSG_LEN))
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[2]),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 11. mako_ident_apply_field
register_spec(
    ProofSpec(
        name="mako_ident_apply_field",
        setup=lambda s: s.regions.append(
            MemRegion("out", bv64(B0), bv64(IDENT_SIZE), writable=True)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            z3.ULE(load_le(s.mem, bv64(B0 + IDENT_NUM_ADDRS), 8), bv64(IDENT_MAX_ADDRS)),
            z3.ULE(load_le(s.mem, bv64(B0 + IDENT_NUM_PROTOS), 8), bv64(IDENT_MAX_PROTOS)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.ULE(load_le(r.mem, bv64(B0 + IDENT_NUM_ADDRS), 8), bv64(IDENT_MAX_ADDRS)),
            z3.ULE(load_le(r.mem, bv64(B0 + IDENT_NUM_PROTOS), 8), bv64(IDENT_MAX_PROTOS)),
        ),
    )
)

# 12. mako_ident_decode
register_spec(
    ProofSpec(
        name="mako_ident_decode",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("buf", bv64(B0), bv64(IDENT_MAX_MSG_LEN), writable=False),
                MemRegion("out", bv64(B1), bv64(IDENT_SIZE), writable=True),
            ]
        ),
        precond=lambda s: z3.And(s.regs[0] == bv64(B0), s.regs[2] == bv64(B1)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lidd_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(IDENT_MAX_MSG_LEN)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[22],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    )
)

# 13. mako_ident_has_protocol
register_spec(
    ProofSpec(
        name="mako_ident_has_protocol",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False),
                MemRegion("proto", bv64(B1), bv64(IDENT_MAX_STR_LEN), writable=False),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[1] == bv64(B1),
            z3.ULE(s.regs[2], bv64(IDENT_MAX_STR_LEN)),
        ),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lidhp_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(IDENT_MAX_PROTOS)),
                    z3.ULE(st.regs[23], st.regs[22]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: st.regs[22] - st.regs[23],
            ),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)

# 14. mako_ident_cap_flags
register_spec(
    ProofSpec(
        name="mako_ident_cap_flags",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False)
        ),
        precond=lambda s: s.regs[0] == bv64(B0),
        call_handler=_stub,
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(15)),
    )
)

# 15. mako_ident_is_mako_agent
register_spec(
    ProofSpec(
        name="mako_ident_is_mako_agent",
        setup=lambda s: s.regions.append(
            MemRegion("id", bv64(B0), bv64(IDENT_SIZE), writable=False)
        ),
        precond=lambda s: s.regs[0] == bv64(B0),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)
