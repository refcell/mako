"""Formal Z3 specifications for src/utilities/net/gossipsub.S (20 functions)."""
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

PB_WT_VARINT = 0
PB_WT_FIXED64 = 1
PB_WT_BYTES = 2
PB_WT_FIXED32 = 5

GSUB_MAX_TOPIC = 256
GSUB_MAX_DATA = 1048576
GSUB_MAX_MSG_ID = 64
GSUB_OP_MSG_ID_LEN = 20
GSUB_MAX_RPC_LEN = 1048576
GSUB_OP_MAX_VER = 3
GSUB_SEEN_CAP = 64
GSUB_SE_EXPIRY = 24
GSUB_SE_SIZE = 32
GSUB_SC_HEAD = 0
GSUB_SC_COUNT = 8
GSUB_SC_ENTRIES = 16
GSUB_SC_SIZE = 2064

GSUB_CTRL_IHAVE = 1
GSUB_CTRL_PRUNE = 4

BUF_BASE = 0x50000000
DST_BASE = 0x60000000
OUT_BASE = 0x70000000
AUX_BASE = 0x80000000
MAX_BUF = GSUB_MAX_RPC_LEN + 64


_UV_LEN = z3.Function("gsub_uv_len", z3.BitVecSort(64), z3.BitVecSort(64))


def _stub(st, target, obs):
    tag = f"{target}_{st.pc:x}_{len(obs)}"
    if target == "mako_gsub_uvarint_encode":
        val = st.regs[0]
        cap = st.regs[2]
        clobber_caller_saved(st, tag)
        ln = _UV_LEN(val)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(10))))
        st.regs[0] = z3.If(z3.ULE(ln, cap), ln, bv64(MAKO_ERR_BOUNDS))
        return True
    if target == "mako_framed_uvarint_len":
        val = st.regs[0]
        clobber_caller_saved(st, tag)
        ln = _UV_LEN(val)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(10))))
        st.regs[0] = ln
        return True
    if target == "mako_framed_uvarint_peek":
        rem = st.regs[1]
        vout = st.regs[2]
        uout = st.regs[3]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"uvp_rc_{tag}", 64)
        val = z3.BitVec(f"uvp_v_{tag}", 64)
        used = z3.BitVec(f"uvp_u_{tag}", 64)
        ok = rc == bv64(MAKO_OK)
        st.path_conds.append(z3.Or(ok, rc == bv64(MAKO_ERR_INVALID)))
        st.path_conds.append(
            z3.Implies(ok, z3.And(z3.UGE(used, bv64(1)), z3.ULE(used, bv64(10)), z3.ULE(used, rem)))
        )
        st.mem = store_le(st.mem, vout, val, 8)
        st.mem = store_le(st.mem, uout, used, 8)
        st.regs[0] = rc
        return True
    if target == "mako_gsub_pb_write_bytes_field":
        cap = st.regs[4]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"wbf_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(2)), z3.ULE(rc, cap), z3.ULE(rc, bv64(GSUB_MAX_DATA + 20))),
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
        fnum = z3.BitVec(f"rf_fn_{tag}", 64)
        wt = z3.BitVec(f"rf_wt_{tag}", 64)
        vptr = z3.BitVec(f"rf_vp_{tag}", 64)
        blen = z3.BitVec(f"rf_bl_{tag}", 64)
        ok = z3.And(z3.UGT(rc, pos), z3.ULE(rc, ln))
        st.path_conds.append(z3.Or(ok, rc == bv64(MAKO_ERR_INVALID), rc == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(
            z3.Implies(
                ok,
                z3.And(
                    z3.UGE(fnum, bv64(1)),
                    z3.ULE(blen, ln),
                    z3.Implies(
                        wt == bv64(PB_WT_BYTES),
                        z3.And(
                            z3.UGE(vptr, src),
                            z3.ULE(vptr - src, ln),
                            z3.ULE(vptr - src + blen, ln),
                        ),
                    ),
                ),
            )
        )
        st.mem = store_le(st.mem, out, fnum, 8)
        st.mem = store_le(st.mem, out + bv64(8), wt, 8)
        st.mem = store_le(st.mem, out + bv64(16), vptr, 8)
        st.mem = store_le(st.mem, out + bv64(24), blen, 8)
        st.regs[0] = rc
        return True
    if target == "mako_gsub_msg_body_len":
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"mbl_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(5)), z3.ULE(rc, bv64(GSUB_MAX_DATA + 1024))),
                rc == bv64(MAKO_ERR_INVALID),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_gsub_encode_msg_body":
        cap = st.regs[2]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"emb_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(5)), z3.ULE(rc, cap)),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_gsub_encode_prune_body":
        cap = st.regs[4]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"epb_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(3)), z3.ULE(rc, cap)),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_gsub_decode_ctrl_inner":
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"dci_rc_{tag}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = rc
        return True
    if target == "mako_u64_to_dec":
        clobber_caller_saved(st, tag)
        dlen = z3.BitVec(f"dec_l_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(dlen, bv64(1)), z3.ULE(dlen, bv64(20))))
        st.regs[0] = dlen
        return True
    if target == "mako_bufio_copy":
        clobber_caller_saved(st, tag)
        return True
    if target in ("mako_sha256_init", "mako_sha256_update", "mako_sha256_final"):
        clobber_caller_saved(st, tag)
        return True
    if target in ("mako_msel_bytes_eq", "mako_gsub_seen_has"):
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"eq_{tag}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return True
    return False


# 1. mako_gsub_uvarint_encode
register_spec(
    ProofSpec(
        name="mako_gsub_uvarint_encode",
        setup=lambda s: s.regions.extend([MemRegion("dst", s.regs[1], bv64(64), writable=True)]),
        precond=lambda s: z3.And(s.regs[1] == bv64(DST_BASE), z3.ULE(s.regs[2], bv64(64))),
        loops=(
            LoopInvariant(
                label=".Lgsuve_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], bv64(9)),
                    z3.ULE(st.regs[3], e.regs[2]),
                    z3.Implies(st.regs[3] == bv64(9), z3.ULE(st.regs[0], bv64(1))),
                    z3.Implies(st.regs[3] == bv64(8), z3.ULE(st.regs[0], bv64((1 << 8) - 1))),
                    z3.Implies(st.regs[3] == bv64(7), z3.ULE(st.regs[0], bv64((1 << 15) - 1))),
                    z3.Implies(st.regs[3] == bv64(6), z3.ULE(st.regs[0], bv64((1 << 22) - 1))),
                    z3.Implies(st.regs[3] == bv64(5), z3.ULE(st.regs[0], bv64((1 << 29) - 1))),
                    z3.Implies(st.regs[3] == bv64(4), z3.ULE(st.regs[0], bv64((1 << 36) - 1))),
                    z3.Implies(st.regs[3] == bv64(3), z3.ULE(st.regs[0], bv64((1 << 43) - 1))),
                    z3.Implies(st.regs[3] == bv64(2), z3.ULE(st.regs[0], bv64((1 << 50) - 1))),
                    z3.Implies(st.regs[3] == bv64(1), z3.ULE(st.regs[0], bv64((1 << 57) - 1))),
                ),
                variant=lambda e, st: bv64(10) - st.regs[3],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(1)),
                z3.ULE(r.regs[0], bv64(10)),
                z3.ULE(r.regs[0], e.regs[2]),
            ),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 2. mako_gsub_pb_write_bytes_field
register_spec(
    ProofSpec(
        name="mako_gsub_pb_write_bytes_field",
        setup=lambda s: s.regions.extend([
            MemRegion("src", s.regs[1], bv64(MAX_BUF), writable=False),
            MemRegion("dst", s.regs[3], bv64(MAX_BUF), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[1] == bv64(BUF_BASE),
            s.regs[3] == bv64(DST_BASE),
            z3.ULE(s.regs[4], bv64(MAX_BUF)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(2)), z3.ULE(r.regs[0], e.regs[4])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 3. mako_gsub_pb_read_field
register_spec(
    ProofSpec(
        name="mako_gsub_pb_read_field",
        setup=lambda s: s.regions.extend([
            MemRegion("src", s.regs[0], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[3], bv64(32), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[3] == bv64(OUT_BASE)),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGT(r.regs[0], e.regs[2]), z3.ULE(r.regs[0], e.regs[1])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 4. mako_gsub_encode_subopt
register_spec(
    ProofSpec(
        name="mako_gsub_encode_subopt",
        setup=lambda s: s.regions.extend([
            MemRegion("topic", s.regs[1], bv64(GSUB_MAX_TOPIC), writable=False),
            MemRegion("dst", s.regs[3], bv64(1024), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[1] == bv64(BUF_BASE),
            s.regs[3] == bv64(DST_BASE),
            z3.ULE(s.regs[4], bv64(1024)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(6)), z3.ULE(r.regs[0], e.regs[4])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 5. mako_gsub_decode_subopt
register_spec(
    ProofSpec(
        name="mako_gsub_decode_subopt",
        setup=lambda s: s.regions.extend([
            MemRegion("buf", s.regs[0], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[2], bv64(24), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[2] == bv64(OUT_BASE)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lgsdso_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(112),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(GSUB_MAX_RPC_LEN)),
                    z3.ULE(st.regs[23], bv64(1)),
                    z3.ULE(st.regs[25], bv64(GSUB_MAX_TOPIC)),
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
                variant=lambda e, st: e.regs[1] - st.regs[22],
            ),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(1)),
                    z3.UGE(load_le(r.mem, e.regs[2] + bv64(16), 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[2] + bv64(16), 8), bv64(GSUB_MAX_TOPIC)),
                ),
            ),
        ),
    )
)

# 6. mako_gsub_msg_body_len
register_spec(
    ProofSpec(
        name="mako_gsub_msg_body_len",
        setup=lambda s: s.regions.extend([MemRegion("msg", s.regs[0], bv64(80), writable=False)]),
        precond=lambda s: s.regs[0] == bv64(BUF_BASE),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(5)), z3.ULE(r.regs[0], bv64(GSUB_MAX_DATA + 1024))),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)

# 7. mako_gsub_encode_msg_body
register_spec(
    ProofSpec(
        name="mako_gsub_encode_msg_body",
        setup=lambda s: s.regions.extend([
            MemRegion("msg", s.regs[0], bv64(80), writable=False),
            MemRegion("dst", s.regs[1], bv64(MAX_BUF), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(BUF_BASE),
            s.regs[1] == bv64(DST_BASE),
            z3.ULE(s.regs[2], bv64(MAX_BUF)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(4)), z3.ULE(r.regs[0], e.regs[2])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 8. mako_gsub_encode_publish
register_spec(
    ProofSpec(
        name="mako_gsub_encode_publish",
        setup=lambda s: s.regions.extend([
            MemRegion("msg", s.regs[0], bv64(80), writable=False),
            MemRegion("dst", s.regs[1], bv64(MAX_BUF), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(BUF_BASE),
            s.regs[1] == bv64(DST_BASE),
            z3.ULE(s.regs[2], bv64(MAX_BUF)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(7)), z3.ULE(r.regs[0], e.regs[2])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 9. mako_gsub_decode_msg
register_spec(
    ProofSpec(
        name="mako_gsub_decode_msg",
        setup=lambda s: s.regions.extend([
            MemRegion("buf", s.regs[0], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[2], bv64(80), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[2] == bv64(OUT_BASE)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lgsdm_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(GSUB_MAX_RPC_LEN)),
                    z3.ULE(st.regs[23], bv64(GSUB_MAX_TOPIC)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[22],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    )
)

# 10. mako_gsub_encode_graft
register_spec(
    ProofSpec(
        name="mako_gsub_encode_graft",
        setup=lambda s: s.regions.extend([
            MemRegion("topic", s.regs[0], bv64(GSUB_MAX_TOPIC), writable=False),
            MemRegion("dst", s.regs[2], bv64(1024), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(BUF_BASE),
            s.regs[2] == bv64(DST_BASE),
            z3.ULE(s.regs[3], bv64(1024)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(6)), z3.ULE(r.regs[0], e.regs[3])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 11. mako_gsub_encode_prune_body
register_spec(
    ProofSpec(
        name="mako_gsub_encode_prune_body",
        setup=lambda s: s.regions.extend([
            MemRegion("topic", s.regs[0], bv64(GSUB_MAX_TOPIC), writable=False),
            MemRegion("dst", s.regs[3], bv64(1024), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(BUF_BASE),
            s.regs[3] == bv64(DST_BASE),
            z3.ULE(s.regs[4], bv64(1024)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(2)), z3.ULE(r.regs[0], e.regs[4])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 12. mako_gsub_encode_prune
register_spec(
    ProofSpec(
        name="mako_gsub_encode_prune",
        setup=lambda s: s.regions.extend([
            MemRegion("topic", s.regs[0], bv64(GSUB_MAX_TOPIC), writable=False),
            MemRegion("dst", s.regs[3], bv64(1024), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(BUF_BASE),
            s.regs[3] == bv64(DST_BASE),
            z3.ULE(s.regs[4], bv64(1024)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(7)), z3.ULE(r.regs[0], e.regs[4])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 13. mako_gsub_decode_ctrl_inner
register_spec(
    ProofSpec(
        name="mako_gsub_decode_ctrl_inner",
        setup=lambda s: s.regions.extend([
            MemRegion("buf", s.regs[1], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[3], bv64(48), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[1] == bv64(BUF_BASE), s.regs[3] == bv64(OUT_BASE)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lgsdci_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(112),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.UGE(st.regs[19], bv64(GSUB_CTRL_IHAVE)),
                    z3.ULE(st.regs[19], bv64(GSUB_CTRL_PRUNE)),
                    z3.ULE(st.regs[23], e.regs[2]),
                    z3.ULE(e.regs[2], bv64(GSUB_MAX_RPC_LEN)),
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
                variant=lambda e, st: e.regs[2] - st.regs[23],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    )
)

# 14. mako_gsub_decode_control
register_spec(
    ProofSpec(
        name="mako_gsub_decode_control",
        setup=lambda s: s.regions.extend([
            MemRegion("buf", s.regs[0], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[2], bv64(48), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[2] == bv64(OUT_BASE)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lgsdc_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(GSUB_MAX_RPC_LEN)),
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

# 15. mako_gsub_decode_rpc_step
register_spec(
    ProofSpec(
        name="mako_gsub_decode_rpc_step",
        setup=lambda s: s.regions.extend([
            MemRegion("buf", s.regs[0], bv64(MAX_BUF), writable=False),
            MemRegion("out", s.regs[3], bv64(24), writable=True),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[3] == bv64(OUT_BASE)),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGT(r.regs[0], e.regs[2]), z3.ULE(r.regs[0], e.regs[1])),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 16. mako_gsub_op_topic
register_spec(
    ProofSpec(
        name="mako_gsub_op_topic",
        setup=lambda s: s.regions.extend([MemRegion("dst", s.regs[2], bv64(64), writable=True)]),
        precond=lambda s: z3.And(s.regs[2] == bv64(DST_BASE), z3.ULE(s.regs[3], bv64(64))),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(20)),
                z3.ULE(r.regs[0], bv64(39)),
                z3.ULE(r.regs[0], e.regs[3]),
            ),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 17. mako_gsub_op_msg_id
register_spec(
    ProofSpec(
        name="mako_gsub_op_msg_id",
        stack_limit=384,
        setup=lambda s: s.regions.extend([
            MemRegion("topic", s.regs[1], bv64(GSUB_MAX_TOPIC), writable=False),
            MemRegion("data", s.regs[3], bv64(MAX_BUF), writable=False),
            MemRegion("out_id", s.regs[5], bv64(20), writable=True),
        ]),
        precond=lambda s: z3.And(
            s.regs[1] == bv64(BUF_BASE),
            s.regs[3] == bv64(AUX_BASE),
            s.regs[5] == bv64(OUT_BASE),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    )
)

# 18. mako_gsub_seen_init
register_spec(
    ProofSpec(
        name="mako_gsub_seen_init",
        setup=lambda s: s.regions.extend(
            [MemRegion("cache", s.regs[0], bv64(GSUB_SC_SIZE), writable=True)]
        ),
        precond=lambda s: s.regs[0] == bv64(OUT_BASE),
        loops=(
            LoopInvariant(
                label=".Lgssi_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[2], bv64(GSUB_SEEN_CAP)),
                    st.regs[1]
                    == e.regs[0] + bv64(GSUB_SC_ENTRIES) + st.regs[2] * bv64(GSUB_SE_SIZE),
                    load_le(st.mem, e.regs[0], 8) == bv64(0),
                    load_le(st.mem, e.regs[0] + bv64(8), 8) == bv64(0),
                ),
                variant=lambda e, st: bv64(GSUB_SEEN_CAP) - st.regs[2],
            ),
        ),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0], 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        ),
    )
)

# 19. mako_gsub_seen_has
register_spec(
    ProofSpec(
        name="mako_gsub_seen_has",
        setup=lambda s: s.regions.extend([
            MemRegion("cache", s.regs[0], bv64(GSUB_SC_SIZE), writable=False),
            MemRegion("id", s.regs[1], bv64(GSUB_OP_MSG_ID_LEN), writable=False),
        ]),
        precond=lambda s: z3.And(s.regs[0] == bv64(BUF_BASE), s.regs[1] == bv64(AUX_BASE)),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lgssh_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(GSUB_SEEN_CAP)),
                    z3.ULE(st.regs[23], st.regs[22]),
                    st.regs[19]
                    == e.regs[0] + bv64(GSUB_SC_ENTRIES) + st.regs[23] * bv64(GSUB_SE_SIZE),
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

# 20. mako_gsub_seen_insert
register_spec(
    ProofSpec(
        name="mako_gsub_seen_insert",
        setup=lambda s: s.regions.extend([
            MemRegion("cache", s.regs[0], bv64(GSUB_SC_SIZE), writable=True),
            MemRegion("id", s.regs[1], bv64(GSUB_OP_MSG_ID_LEN), writable=False),
        ]),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(OUT_BASE),
            s.regs[1] == bv64(AUX_BASE),
            z3.ULT(load_le(s.mem, s.regs[0] + bv64(GSUB_SC_HEAD), 8), bv64(GSUB_SEEN_CAP)),
            z3.ULE(load_le(s.mem, s.regs[0] + bv64(GSUB_SC_COUNT), 8), bv64(GSUB_SEEN_CAP)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULT(load_le(r.mem, e.regs[0] + bv64(GSUB_SC_HEAD), 8), bv64(GSUB_SEEN_CAP)),
            z3.ULE(load_le(r.mem, e.regs[0] + bv64(GSUB_SC_COUNT), 8), bv64(GSUB_SEEN_CAP)),
        ),
    )
)
