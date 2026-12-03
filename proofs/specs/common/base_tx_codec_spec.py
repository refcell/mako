"""Formal verification specs for src/common/consensus/base_tx_codec.S.

Proves all 10 functions covering BaseTx (0x79) Call RLP encode/decode,
CoinbaseTip static phase-0 extraction, TxBaseReceipt committed_phases
validation & status expansion, and EIP-2718 0x79 receipt encode/decode.
"""

from __future__ import annotations

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_RLP_SYNTAX = (1 << 64) - 5

BTXCALL_SIZE = 72
BTXCALL_TO = 0
BTXCALL_VALUE = 24
BTXCALL_DATA = 56

BTXRCPT_SIZE = 320
BTXRCPT_STATUS = 0
BTXRCPT_CUM_GAS = 8
BTXRCPT_COMMITTED = 16
BTXRCPT_FLAGS = 24
BTXRCPT_LOGS = 32
BTXRCPT_BLOOM = 48

BLOOM_SIZE = 256
TX_BASE = 0x79


def _disjoint(a: z3.BitVecRef, alen, b: z3.BitVecRef, blen) -> z3.BoolRef:
    al = bv64(alen) if isinstance(alen, int) else alen
    bl = bv64(blen) if isinstance(blen, int) else blen
    return z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a))


def _load_u256(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        load_le(mem, addr + bv64(24), 8),
        load_le(mem, addr + bv64(16), 8),
        load_le(mem, addr + bv64(8), 8),
        load_le(mem, addr, 8),
    )


# Shared uninterpreted functions for compositional RLP codecs.
UF_W_RC = {}
UF_W_REM = {}
for _nm in ("w_addr", "w_u256", "w_bytes", "w_list", "w_u64"):
    UF_W_RC[_nm] = z3.Function(f"btc_{_nm}_rc", z3.BitVecSort(64), z3.BitVecSort(64))
    UF_W_REM[_nm] = z3.Function(f"btc_{_nm}_rem", z3.BitVecSort(64), z3.BitVecSort(64))

UF_D_RC = {}
UF_D_REM = {}
for _nm in ("d_list", "d_addr", "d_u256", "d_bytes", "d_u64", "d_bool", "d_empty"):
    UF_D_RC[_nm] = z3.Function(f"btc_{_nm}_rc", z3.BitVecSort(64), z3.BitVecSort(64))
    UF_D_REM[_nm] = z3.Function(f"btc_{_nm}_rem", z3.BitVecSort(64), z3.BitVecSort(64))

UF_D_PTR = z3.Function("btc_d_ptr", z3.BitVecSort(64), z3.BitVecSort(64))
UF_D_LEN = z3.Function("btc_d_len", z3.BitVecSort(64), z3.BitVecSort(64))


def _rlp_writer_step(st, name: str, w_ptr: z3.BitVecRef):
    rem = load_le(st.mem, w_ptr + bv64(8), 8)
    rc = UF_W_RC[name](rem)
    nrem = UF_W_REM[name](rem)
    st.path_conds.append(z3.Or(z3.And(rc == bv64(0), z3.ULE(nrem, rem)), rc < bv64(0)))
    st.mem = store_le(st.mem, w_ptr + bv64(8), nrem, 8)
    st.regs[0] = rc


# -- 1. mako_btx_call_encode --


def _ce_setup(st):
    w, call, scr, cap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend(
        [
            MemRegion("w", w, bv64(16), writable=True),
            MemRegion("call", call, bv64(BTXCALL_SIZE), writable=False),
            MemRegion("scr", scr, cap, writable=True),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(call, bv64(0x10000)),
            z3.ULT(call, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(scr, bv64(0x10000)),
            z3.ULT(scr, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cap, bv64(0x10000000)),
            _disjoint(w, 16, sp - bv64(256), 512),
            _disjoint(call, BTXCALL_SIZE, sp - bv64(256), 512),
            _disjoint(w, 16, call, BTXCALL_SIZE),
        ]
    )


def _ce_call(st, target, _obls):
    mapping = {
        "mako_rlp_w_addr": "w_addr",
        "mako_rlp_w_u256": "w_u256",
        "mako_rlp_w_bytes": "w_bytes",
        "mako_rlp_w_list": "w_list",
    }
    if target not in mapping:
        return False
    _rlp_writer_step(st, mapping[target], st.regs[0])
    return True


def _ce_post(e, x):
    return z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] < bv64(0))


register_spec(
    ProofSpec(
        name="mako_btx_call_encode",
        setup=_ce_setup,
        call_handler=_ce_call,
        postcond=_ce_post,
    )
)


# -- 2. mako_btx_call_decode --


def _cd_setup(st):
    call, cur = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("call", call, bv64(BTXCALL_SIZE), writable=True),
            MemRegion("cur", cur, bv64(16), writable=True),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(call, bv64(0x10000)),
            z3.ULT(call, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(cur, bv64(0x10000)),
            z3.ULT(cur, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(call, BTXCALL_SIZE, sp - bv64(256), 512),
            _disjoint(cur, 16, sp - bv64(256), 512),
            _disjoint(call, BTXCALL_SIZE, cur, 16),
        ]
    )


def _cd_call(st, target, _obls):
    mapping = {
        "mako_rlp_decode_list": "d_list",
        "mako_rlp_decode_addr": "d_addr",
        "mako_rlp_decode_u256": "d_u256",
        "mako_rlp_decode_bytes": "d_bytes",
        "mako_rlp_expect_empty": "d_empty",
    }
    if target not in mapping:
        return False
    nm = mapping[target]
    cur_p = st.regs[0] if nm == "d_empty" else st.regs[1]
    rem = load_le(st.mem, cur_p + bv64(8), 8)
    rc = UF_D_RC[nm](rem)
    st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
    if nm != "d_empty":
        st.mem = store_le(st.mem, cur_p + bv64(8), UF_D_REM[nm](rem), 8)
    if nm == "d_list":
        st.mem = store_le(st.mem, st.regs[0], UF_D_PTR(rem), 8)
        st.mem = store_le(st.mem, st.regs[0] + bv64(8), UF_D_LEN(rem), 8)
    st.regs[0] = rc
    return True


register_spec(
    ProofSpec(
        name="mako_btx_call_decode",
        setup=_cd_setup,
        call_handler=_cd_call,
        postcond=_ce_post,
    )
)


# -- 3. mako_btx_coinbase_tip_from_call --


def _ct_setup(st):
    tip, call = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("tip", tip, bv64(32), writable=True),
            MemRegion("call", call, bv64(BTXCALL_SIZE), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(tip, bv64(0x10000)),
            z3.ULT(tip, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(call, bv64(0x10000)),
            z3.ULT(call, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _ct_post(e, x):
    tip, call, cnt = e.regs[0], e.regs[1], e.regs[2]
    dlen = load_le(e.mem, call + bv64(BTXCALL_DATA + 8), 8)
    to_ok = z3.And(
        load_le(e.mem, call + bv64(BTXCALL_TO), 8) == bv64(0x42),
        load_le(e.mem, call + bv64(BTXCALL_TO + 8), 8) == bv64(0),
        load_le(e.mem, call + bv64(BTXCALL_TO + 16), 4) == z3.BitVecVal(0x11000000, 32),
    )
    val = _load_u256(e.mem, call + bv64(BTXCALL_VALUE))
    is_tip = z3.And(cnt == bv64(1), dlen == bv64(0), to_ok, val != z3.BitVecVal(0, 256))
    return z3.If(
        is_tip,
        z3.And(x.regs[0] == bv64(1), _load_u256(x.mem, tip) == val),
        x.regs[0] == bv64(0),
    )


register_spec(
    ProofSpec(name="mako_btx_coinbase_tip_from_call", setup=_ct_setup, postcond=_ct_post)
)


# -- 4. mako_btx_receipt_validate_phases --


def _rvp_post(e, x):
    st_v, comm, pc = e.regs[0], e.regs[1], e.regs[2]
    all_c = comm == pc
    st_b = st_v != bv64(0)
    exp = z3.If(
        z3.UGT(comm, pc),
        bv64(1),
        z3.If(st_b != all_c, bv64(2), bv64(0)),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_btx_receipt_validate_phases",
        setup=lambda st: None,
        postcond=_rvp_post,
    )
)


# -- 5. mako_btx_receipt_phase_committed --


def _rpc_post(e, x):
    return x.regs[0] == z3.If(z3.ULT(e.regs[1], e.regs[0]), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_btx_receipt_phase_committed",
        setup=lambda st: None,
        postcond=_rpc_post,
    )
)


# -- 6. mako_btx_receipt_phase_statuses --


def _rps_setup(st):
    out, cap, pc = st.regs[0], st.regs[1], st.regs[4]
    st.regions.append(MemRegion("out", out, cap, writable=True))
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cap, bv64(0x10000000)),
            z3.ULE(pc, bv64(0x10000000)),
        ]
    )


def _rps_inv(e, st):
    out, cap, st_v, comm, pc = (e.regs[i] for i in range(5))
    i = st.regs[5]
    return z3.And(
        st.regs[0] == out,
        st.regs[1] == cap,
        st.regs[2] == st_v,
        st.regs[3] == comm,
        st.regs[4] == pc,
        z3.ULE(i, pc),
        z3.ULE(comm, pc),
        z3.ULE(pc, cap),
        (st_v != bv64(0)) == (comm == pc),
        st.sp == e.sp,
    )


def _rps_post(e, x):
    _, cap, st_v, comm, pc = (e.regs[i] for i in range(5))
    valid = z3.And(z3.ULE(comm, pc), (st_v != bv64(0)) == (comm == pc))
    return x.regs[0] == z3.If(
        z3.Not(valid),
        bv64(MAKO_ERR_INVALID),
        z3.If(z3.UGT(pc, cap), bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK)),
    )


register_spec(
    ProofSpec(
        name="mako_btx_receipt_phase_statuses",
        setup=_rps_setup,
        loops=[
            LoopInvariant(
                label=".Lrps_loop",
                invariant=_rps_inv,
                variant=lambda e, st: e.regs[4] - st.regs[5],
                havoc_regs=(5, 6),
                havoc_mem=True,
            )
        ],
        postcond=_rps_post,
    )
)


# -- 7. mako_btx_receipt_encode_fields --


def _ref_setup(st):
    w, rcpt = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("w", w, bv64(16), writable=True),
            MemRegion("rcpt", rcpt, bv64(BTXRCPT_SIZE), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(rcpt, bv64(0x10000)),
            z3.ULT(rcpt, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(w, 16, sp - bv64(256), 512),
            _disjoint(rcpt, BTXRCPT_SIZE, sp - bv64(256), 512),
            _disjoint(w, 16, rcpt, BTXRCPT_SIZE),
        ]
    )


def _ref_call(st, target, _obls):
    mapping = {
        "mako_rlp_w_u64": "w_u64",
        "mako_rlp_w_bytes": "w_bytes",
        "mako_rlp_w_list": "w_list",
    }
    if target not in mapping:
        return False
    _rlp_writer_step(st, mapping[target], st.regs[0])
    return True


def _ref_post(e, x):
    status = load_le(e.mem, e.regs[1] + bv64(BTXRCPT_STATUS), 8)
    return z3.If(
        z3.UGT(status, bv64(1)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] < bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_btx_receipt_encode_fields",
        setup=_ref_setup,
        call_handler=_ref_call,
        postcond=_ref_post,
    )
)


# -- 8. mako_btx_receipt_encode --

UF_EF_RC = z3.Function("btc_ef_rc", z3.BitVecSort(64), z3.BitVecSort(64))
UF_EF_REM = z3.Function("btc_ef_rem", z3.BitVecSort(64), z3.BitVecSort(64))
UF_EL_RC = z3.Function("btc_el_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _re_setup(st):
    dst, cap, rcpt, scr, scap = (st.regs[i] for i in range(5))
    st.regions.extend(
        [
            MemRegion("dst", dst, cap, writable=True),
            MemRegion("rcpt", rcpt, bv64(BTXRCPT_SIZE), writable=False),
            MemRegion("scr", scr, scap, writable=True),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(dst, bv64(0x10000)),
            z3.ULT(dst, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(rcpt, bv64(0x10000)),
            z3.ULT(rcpt, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(scr, bv64(0x10000)),
            z3.ULT(scr, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cap, bv64(0x10000000)),
            z3.ULE(scap, bv64(0x10000000)),
            _disjoint(dst, cap, sp - bv64(256), 512),
            _disjoint(rcpt, BTXRCPT_SIZE, sp - bv64(256), 512),
        ]
    )


def _re_call(st, target, _obls):
    if target == "mako_btx_receipt_encode_fields":
        w_p = st.regs[0]
        rem = load_le(st.mem, w_p + bv64(8), 8)
        rc = UF_EF_RC(rem)
        nrem = UF_EF_REM(rem)
        st.path_conds.append(z3.Or(z3.And(rc == bv64(0), z3.ULE(nrem, rem)), rc < bv64(0)))
        st.mem = store_le(st.mem, w_p + bv64(8), nrem, 8)
        st.regs[0] = rc
        return True
    if target == "mako_rlp_encode_list":
        cap_rem, flen = st.regs[1], st.regs[3]
        rc = UF_EL_RC(cap_rem, flen)
        st.path_conds.append(z3.Or(z3.And(rc >= bv64(0), z3.ULE(rc, cap_rem)), rc < bv64(0)))
        st.regs[0] = rc
        return True
    return False


def _re_post(e, x):
    dst, cap, _, _, scap = (e.regs[i] for i in range(5))
    ef_rc = UF_EF_RC(scap)
    flen = scap - UF_EF_REM(scap)
    el_rc = UF_EL_RC(cap - bv64(1), flen)
    return z3.If(
        cap == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.If(
            ef_rc != bv64(0),
            x.regs[0] == ef_rc,
            z3.If(
                el_rc < bv64(0),
                x.regs[0] == el_rc,
                z3.And(
                    x.regs[0] == el_rc + bv64(1),
                    load_le(x.mem, dst, 1) == z3.BitVecVal(TX_BASE, 8),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_btx_receipt_encode",
        setup=_re_setup,
        call_handler=_re_call,
        postcond=_re_post,
    )
)


# -- 9. mako_btx_receipt_decode_fields --


def _rdf_setup(st):
    rcpt, cur = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("rcpt", rcpt, bv64(BTXRCPT_SIZE), writable=True),
            MemRegion("cur", cur, bv64(16), writable=True),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(rcpt, bv64(0x10000)),
            z3.ULT(rcpt, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(cur, bv64(0x10000)),
            z3.ULT(cur, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(rcpt, BTXRCPT_SIZE, sp - bv64(256), 512),
            _disjoint(cur, 16, sp - bv64(256), 512),
            _disjoint(rcpt, BTXRCPT_SIZE, cur, 16),
        ]
    )


def _rdf_call(st, target, _obls):
    if target == "mako_bytes_copy":
        return True
    mapping = {
        "mako_tx_decode_bool": "d_bool",
        "mako_rlp_decode_u64": "d_u64",
        "mako_rlp_decode_bytes": "d_bytes",
        "mako_rlp_decode_list": "d_list",
        "mako_rlp_expect_empty": "d_empty",
    }
    if target not in mapping:
        return False
    nm = mapping[target]
    cur_p = st.regs[0] if nm == "d_empty" else st.regs[1]
    rem = load_le(st.mem, cur_p + bv64(8), 8)
    rc = UF_D_RC[nm](rem)
    st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
    if nm != "d_empty":
        st.mem = store_le(st.mem, cur_p + bv64(8), UF_D_REM[nm](rem), 8)
    if nm in ("d_bytes", "d_list"):
        st.mem = store_le(st.mem, st.regs[0], UF_D_PTR(rem), 8)
        st.mem = store_le(st.mem, st.regs[0] + bv64(8), UF_D_LEN(rem), 8)
    st.regs[0] = rc
    return True


register_spec(
    ProofSpec(
        name="mako_btx_receipt_decode_fields",
        setup=_rdf_setup,
        call_handler=_rdf_call,
        postcond=_ce_post,
    )
)


# -- 10. mako_btx_receipt_decode --

UF_DF_RC = z3.Function("btc_df_rc", z3.BitVecSort(64), z3.BitVecSort(64))


def _rd_setup(st):
    rcpt, src, slen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("rcpt", rcpt, bv64(BTXRCPT_SIZE), writable=True),
            MemRegion("src", src, slen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(rcpt, bv64(0x10000)),
            z3.ULT(rcpt, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(src, bv64(0x10000)),
            z3.ULT(src, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(slen, bv64(0x10000000)),
            _disjoint(rcpt, BTXRCPT_SIZE, sp - bv64(256), 512),
            _disjoint(src, slen, sp - bv64(256), 512),
        ]
    )


def _rd_call(st, target, _obls):
    if target == "mako_btx_receipt_decode_fields":
        rem = load_le(st.mem, st.regs[1] + bv64(8), 8)
        rc = UF_DF_RC(rem)
        st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
        st.regs[0] = rc
        return True
    return _rdf_call(st, target, _obls)


def _rd_post(e, x):
    src, slen = e.regs[1], e.regs[2]
    return z3.If(
        slen == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        z3.If(
            load_le(e.mem, src, 1) != z3.BitVecVal(TX_BASE, 8),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] < bv64(0)),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_btx_receipt_decode",
        setup=_rd_setup,
        call_handler=_rd_call,
        postcond=_rd_post,
    )
)
