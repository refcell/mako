"""Formal Z3 specifications for pure-ASM L1/L2 JSON-RPC 2.0 wire clients.

Covers all 24 functions in src/batcher/service/rpc_wire.S:
  - Helpers (7): mako_bwire_{zero_qwords,w_hdr,w_hex_bytes,enc_zero_param,
    extract_result,obj_get_u64,obj_get_b256}
  - Request encoders (7): mako_bwire_enc_{block_number,blob_base_fee,
    get_block_by_number,get_tx_count,get_tx_receipt,send_raw_tx,
    eth_call_batcher_hash}
  - Response decoders (10): mako_bwire_dec_{u64_result,b256_result,batcher_hash,
    block_by_number,tx_receipt}, mako_bwire_parse_{tx_elem,block_txs,
    block_req_fields,block_opt_fields,rcpt_core}
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13

BWIRE_BLK_SIZE = 144
BWIRE_BLK_QWORDS = 18
BWIRE_RCPT_SIZE = 128
BWIRE_RCPT_QWORDS = 16
BWIRE_MAX_HEX_BYTES = 1048576

JSON_W_BUF = 0
JSON_W_CAP = 8
JSON_W_LEN = 16
JSON_W_SIZE = 24

RPC_RESP_RESULT_OFF = 16
RPC_RESP_RESULT_LEN = 24
RPC_RESP_ERR_CODE = 32
RPC_RESP_FLAGS = 56
RPC_RESP_FLAG_OK = 1
RPC_RESP_FLAG_ERR = 2

_CTR = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _CTR
    _CTR += 1
    return z3.BitVec(f"{prefix}_{_CTR}", 64)


def _add_reg(
    st: SymState,
    idx: int,
    name: str,
    base: int,
    size: z3.BitVecRef | int,
    writable: bool,
) -> None:
    b = bv64(base)
    sz = bv64(size) if isinstance(size, int) else size
    st.regs[idx] = b
    st.regions.append(MemRegion(name, b, sz, writable=writable))


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    if reg_name == "stack":
        sbase = st.stack_top - bv64(st.stack_limit)
        slen = bv64(st.stack_limit)
        allowed.append(
            z3.And(
                z3.UGE(ptr, sbase),
                z3.ULE(length, slen),
                z3.ULE(ptr - sbase, slen - length),
            )
        )
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(length, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - length),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        if (
            z3.is_bv_value(z3.simplify(wa - st.sp))
            and 0 <= z3.simplify(wa - st.sp).as_long() < frame_size
        ):
            sw.append((wa, wv, wl))
            cov.add((z3.simplify(wa - st.sp).as_long(), wl))
    st.mem = SymMem(z3.Array(f"m_bw_{_fresh('h')}", z3.BitVecSort(64), z3.BitVecSort(8)), ())
    for wa, wv, wl in sw:
        st.mem = st.mem.store(wa, wv, wl)


def _ok_or_bnd(r: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_BOUNDS))


def _ok_nf_inv(r: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        r == bv64(MAKO_OK),
        r == bv64(MAKO_ERR_NOT_FOUND),
        r == bv64(MAKO_ERR_INVALID),
    )


def _ok_or_inv(r: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID))


def _len_or_bnd(r: z3.BitVecRef, cap: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(r == bv64(MAKO_ERR_BOUNDS), z3.ULE(r, cap))


# ---------------------------------------------------------------------------
# Shared call handler for non-leaf bwire functions
# ---------------------------------------------------------------------------


def _make_call_handler(
    frame_size: int,
    cap_reg_ref=None,
    resp_len_ref=None,
    w_is_stack: bool = False,
):
    def _h(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
        w_reg = "stack" if w_is_stack else "w"
        if callee == "mako_bwire_zero_qwords":
            _chk(st, st.regs[0], st.regs[1] * bv64(8), True, obs, "zq")
            clobber_caller_saved(st, "zq")
            _havoc(st, frame_size)
            return True

        if callee == "mako_channel_load_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, "ld64")
            val = st.mem.load(st.regs[0] + st.regs[1], 8)
            clobber_caller_saved(st, "ld64")
            st.regs[0] = val
            return True

        if callee == "mako_channel_store_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, "st64")
            addr = st.regs[0] + st.regs[1]
            val = st.regs[2]
            clobber_caller_saved(st, "st64")
            st.mem = st.mem.store(addr, val, 8)
            return True

        if callee == "mako_json_w_init":
            _chk(st, st.regs[0], bv64(JSON_W_SIZE), True, obs, "jwi_w", w_reg)
            _chk(st, st.regs[1], st.regs[2], True, obs, "jwi_out")
            wptr, obuf, ocap = st.regs[0], st.regs[1], st.regs[2]
            clobber_caller_saved(st, "jwi")
            st.mem = st.mem.store(wptr + bv64(JSON_W_BUF), obuf, 8)
            st.mem = st.mem.store(wptr + bv64(JSON_W_CAP), ocap, 8)
            st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), bv64(0), 8)
            return True

        if callee == "mako_json_w_raw":
            _chk(st, st.regs[0], bv64(JSON_W_SIZE), True, obs, "jwr_w", w_reg)
            _chk(st, st.regs[1], st.regs[2], False, obs, "jwr_s")
            wptr = st.regs[0]
            ocap = st.mem.load(wptr + bv64(JSON_W_CAP), 8)
            clobber_caller_saved(st, "jwr")
            ok = z3.Bool(f"jwr_ok_{_fresh('b')}")
            nlen = _fresh("jwr_len")
            st.path_conds.append(z3.ULE(nlen, ocap))
            st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), nlen, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_BOUNDS))
            return True

        if callee in ("mako_json_w_u64", "mako_json_w_hex_u64", "mako_json_w_byte"):
            _chk(st, st.regs[0], bv64(JSON_W_SIZE), True, obs, f"{callee}_w", w_reg)
            wptr = st.regs[0]
            ocap = st.mem.load(wptr + bv64(JSON_W_CAP), 8)
            clobber_caller_saved(st, callee)
            ok = z3.Bool(f"jw_ok_{_fresh('b')}")
            nlen = _fresh("jw_len")
            st.path_conds.append(z3.ULE(nlen, ocap))
            st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), nlen, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_BOUNDS))
            return True

        if callee == "mako_hex_encode":
            _chk(st, st.regs[0], st.regs[2] * bv64(2), True, obs, "hx_dst")
            _chk(st, st.regs[1], st.regs[2], False, obs, "hx_src")
            n = st.regs[2]
            clobber_caller_saved(st, "hx")
            st.regs[0] = n * bv64(2)
            return True

        if callee == "mako_bwire_w_hdr":
            _chk(st, st.regs[0], bv64(JSON_W_SIZE), True, obs, "whdr_w", w_reg)
            _chk(st, st.regs[2], st.regs[3], False, obs, "whdr_m")
            wptr = st.regs[0]
            ocap = st.mem.load(wptr + bv64(JSON_W_CAP), 8)
            clobber_caller_saved(st, "whdr")
            ok = z3.Bool(f"whdr_ok_{_fresh('b')}")
            nlen = _fresh("whdr_len")
            st.path_conds.append(z3.ULE(nlen, ocap))
            st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), nlen, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_BOUNDS))
            return True

        if callee == "mako_bwire_w_hex_bytes":
            _chk(st, st.regs[0], bv64(JSON_W_SIZE), True, obs, "whx_w", w_reg)
            _chk(st, st.regs[1], st.regs[2], False, obs, "whx_s")
            wptr = st.regs[0]
            ocap = st.mem.load(wptr + bv64(JSON_W_CAP), 8)
            clobber_caller_saved(st, "whx")
            ok = z3.Bool(f"whx_ok_{_fresh('b')}")
            nlen = _fresh("whx_len")
            st.path_conds.append(z3.ULE(nlen, ocap))
            st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), nlen, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_BOUNDS))
            return True

        if callee == "mako_bwire_enc_zero_param":
            _chk(st, st.regs[1], st.regs[2], False, obs, "ezp_m")
            _chk(st, st.regs[3], st.regs[4], True, obs, "ezp_out")
            ocap = st.regs[4]
            clobber_caller_saved(st, "ezp")
            ok = z3.Bool(f"ezp_ok_{_fresh('b')}")
            nlen = _fresh("ezp_len")
            st.path_conds.append(z3.ULE(nlen, ocap))
            st.regs[0] = z3.If(ok, nlen, bv64(MAKO_ERR_BOUNDS))
            return True

        if callee == "mako_json_skip_ws":
            _chk(st, st.regs[0], st.regs[2], False, obs, "skws")
            blen = st.regs[2]
            clobber_caller_saved(st, "skws")
            pos = _fresh("ws_pos")
            st.path_conds.append(z3.ULE(pos, blen))
            st.regs[0] = pos
            return True

        if callee == "mako_rpc_parse_resp":
            _chk(st, st.regs[0], st.regs[2], False, obs, "rpr_buf")
            _chk(st, st.regs[3], bv64(64), True, obs, "rpr_out", "stack")
            rptr = st.regs[3]
            blen = st.regs[2]
            clobber_caller_saved(st, "rpr")
            ok = z3.Bool(f"rpr_ok_{_fresh('b')}")
            flags = _fresh("rpr_flags")
            roff = _fresh("rpr_off")
            rlen = _fresh("rpr_len")
            ecode = _fresh("rpr_ec")
            st.path_conds.append(
                z3.Or(flags == bv64(RPC_RESP_FLAG_OK), flags == bv64(RPC_RESP_FLAG_ERR))
            )
            st.path_conds.append(z3.ULE(roff, blen))
            st.path_conds.append(z3.ULE(rlen, blen - roff))
            st.mem = st.mem.store(rptr + bv64(RPC_RESP_FLAGS), flags, 8)
            st.mem = st.mem.store(rptr + bv64(RPC_RESP_RESULT_OFF), roff, 8)
            st.mem = st.mem.store(rptr + bv64(RPC_RESP_RESULT_LEN), rlen, 8)
            st.mem = st.mem.store(rptr + bv64(RPC_RESP_ERR_CODE), ecode, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_json_bytes_eq":
            _chk(st, st.regs[0], st.regs[2], False, obs, "beq_a")
            _chk(st, st.regs[1], st.regs[2], False, obs, "beq_b")
            clobber_caller_saved(st, "beq")
            eq = z3.Bool(f"beq_{_fresh('b')}")
            st.regs[0] = z3.If(eq, bv64(1), bv64(0))
            return True

        if callee == "mako_json_peek_byte":
            _chk(st, st.regs[0], st.regs[2], False, obs, "peek")
            clobber_caller_saved(st, "peek")
            b = _fresh("pk")
            st.path_conds.append(
                z3.Or(b == bv64(MAKO_ERR_INVALID), z3.ULE(b, bv64(255)))
            )
            st.regs[0] = b
            return True

        if callee == "mako_json_obj_get":
            _chk(st, st.regs[0], st.regs[2], False, obs, "og_buf")
            _chk(st, st.regs[3], st.regs[4], False, obs, "og_key")
            _chk(st, st.regs[5], bv64(8), True, obs, "og_vo", "stack")
            _chk(st, st.regs[6], bv64(8), True, obs, "og_vl", "stack")
            blen, vop, vlp = st.regs[2], st.regs[5], st.regs[6]
            clobber_caller_saved(st, "og")
            rc = _fresh("og_rc")
            vo = _fresh("og_vo")
            vl = _fresh("og_vl")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_NOT_FOUND),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.path_conds.append(z3.ULE(vo, blen))
            st.path_conds.append(z3.ULE(vl, blen - vo))
            st.mem = st.mem.store(vop, vo, 8)
            st.mem = st.mem.store(vlp, vl, 8)
            st.regs[0] = rc
            return True

        if callee == "mako_brn_parse_u64_field":
            _chk(st, st.regs[0], st.regs[1], False, obs, "pu64_s")
            _chk(st, st.regs[2], bv64(8), True, obs, "pu64_o")
            clobber_caller_saved(st, "pu64")
            ok = z3.Bool(f"pu64_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_brn_parse_hex32_str":
            _chk(st, st.regs[0], st.regs[1], False, obs, "ph32_s")
            _chk(st, st.regs[2], bv64(32), True, obs, "ph32_o")
            clobber_caller_saved(st, "ph32")
            ok = z3.Bool(f"ph32_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bsyc_decode_batcher_hash":
            _chk(st, st.regs[0], bv64(32), False, obs, "dbh_in", "stack")
            _chk(st, st.regs[1], bv64(20), True, obs, "dbh_out")
            clobber_caller_saved(st, "dbh")
            ok = z3.Bool(f"dbh_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bwire_extract_result":
            _chk(st, st.regs[0], st.regs[1], False, obs, "ex_resp")
            _chk(st, st.regs[2], bv64(8), True, obs, "ex_ro", "stack")
            _chk(st, st.regs[3], bv64(8), True, obs, "ex_rl", "stack")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            errp = st.regs[4]
            # Nullable rpc_err_out: either 0 or valid 8B writable region.
            allowed_err = [errp == bv64(0)]
            for reg in st.regions:
                if reg.writable:
                    allowed_err.append(
                        z3.And(
                            z3.UGE(errp, reg.base),
                            z3.ULE(bv64(8), reg.length),
                            z3.ULE(errp - reg.base, reg.length - bv64(8)),
                        )
                    )
            obs.append(("call_bounds_ex_err", z3.Implies(pcond, z3.Or(*allowed_err))))
            blen, rop, rlp = st.regs[1], st.regs[2], st.regs[3]
            clobber_caller_saved(st, "ex")
            rc = _fresh("ex_rc")
            ro = _fresh("ex_ro")
            rl = _fresh("ex_rl")
            st.path_conds.append(_ok_nf_inv(rc))
            st.path_conds.append(z3.ULE(ro, blen))
            st.path_conds.append(z3.ULE(rl, blen - ro))
            st.mem = st.mem.store(rop, ro, 8)
            st.mem = st.mem.store(rlp, rl, 8)
            st.regs[0] = rc
            return True

        if callee == "mako_bwire_dec_b256_result":
            _chk(st, st.regs[0], st.regs[1], False, obs, "db_resp")
            _chk(st, st.regs[2], bv64(32), True, obs, "db_out", "stack")
            clobber_caller_saved(st, "db")
            rc = _fresh("db_rc")
            st.path_conds.append(_ok_nf_inv(rc))
            st.regs[0] = rc
            return True

        if callee == "mako_bwire_obj_get_u64":
            _chk(st, st.regs[0], st.regs[2], False, obs, "ogu_buf")
            _chk(st, st.regs[3], st.regs[4], False, obs, "ogu_k")
            _chk(st, st.regs[5], bv64(8), True, obs, "ogu_o")
            clobber_caller_saved(st, "ogu")
            rc = _fresh("ogu_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_NOT_FOUND),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = rc
            return True

        if callee == "mako_bwire_obj_get_b256":
            _chk(st, st.regs[0], st.regs[2], False, obs, "ogb_buf")
            _chk(st, st.regs[3], st.regs[4], False, obs, "ogb_k")
            _chk(st, st.regs[5], bv64(32), True, obs, "ogb_o")
            clobber_caller_saved(st, "ogb")
            rc = _fresh("ogb_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_NOT_FOUND),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = rc
            return True

        if callee == "mako_json_arr_init":
            _chk(st, st.regs[0], st.regs[2], False, obs, "ai_buf")
            _chk(st, st.regs[3], bv64(8), True, obs, "ai_cur", "stack")
            blen, curp = st.regs[2], st.regs[3]
            clobber_caller_saved(st, "ai")
            ok = z3.Bool(f"ai_ok_{_fresh('b')}")
            cur = _fresh("ai_cur")
            st.path_conds.append(z3.ULE(cur, blen))
            st.mem = st.mem.store(curp, cur, 8)
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_json_arr_next":
            _chk(st, st.regs[0], st.regs[1], False, obs, "an_buf")
            _chk(st, st.regs[2], bv64(8), True, obs, "an_cur", "stack")
            _chk(st, st.regs[3], bv64(8), True, obs, "an_eo", "stack")
            _chk(st, st.regs[4], bv64(8), True, obs, "an_el", "stack")
            blen, curp, eop, elp = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
            clobber_caller_saved(st, "an")
            rc = _fresh("an_rc")
            ncur = _fresh("an_cur")
            eo = _fresh("an_eo")
            el = _fresh("an_el")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(1),
                    rc == bv64(0),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.mem = st.mem.store(curp, ncur, 8)
            st.mem = st.mem.store(eop, eo, 8)
            st.mem = st.mem.store(elp, el, 8)
            st.regs[0] = rc
            return True

        if callee == "mako_bwire_parse_tx_elem":
            _chk(st, st.regs[0], st.regs[3], False, obs, "pte_buf")
            _chk(st, st.regs[4], bv64(32), True, obs, "pte_out")
            clobber_caller_saved(st, "pte")
            ok = z3.Bool(f"pte_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bwire_parse_block_txs":
            _chk(st, st.regs[0], st.regs[2], False, obs, "pbt_buf")
            _chk(st, st.regs[5], bv64(8), True, obs, "pbt_tot")
            _chk(st, st.regs[6], bv64(8), True, obs, "pbt_sto")
            clobber_caller_saved(st, "pbt")
            ok = z3.Bool(f"pbt_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bwire_parse_block_req_fields":
            _chk(st, st.regs[0], st.regs[2], False, obs, "pbr_buf")
            _chk(st, st.regs[3], bv64(BWIRE_BLK_SIZE), True, obs, "pbr_blk")
            clobber_caller_saved(st, "pbr")
            ok = z3.Bool(f"pbr_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bwire_parse_block_opt_fields":
            _chk(st, st.regs[0], st.regs[2], False, obs, "pbo_buf")
            _chk(st, st.regs[3], bv64(BWIRE_BLK_SIZE), True, obs, "pbo_blk")
            clobber_caller_saved(st, "pbo")
            ok = z3.Bool(f"pbo_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        if callee == "mako_bwire_parse_rcpt_core":
            _chk(st, st.regs[0], st.regs[2], False, obs, "prc_buf")
            _chk(st, st.regs[3], bv64(BWIRE_RCPT_SIZE), True, obs, "prc_rcpt")
            clobber_caller_saved(st, "prc")
            ok = z3.Bool(f"prc_ok_{_fresh('b')}")
            st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
            return True

        return False

    return _h


# ---------------------------------------------------------------------------
# 1. mako_bwire_zero_qwords (leaf loop)
# ---------------------------------------------------------------------------


def _setup_zero_qwords(st: SymState) -> None:
    cnt = z3.BitVec("zq_cnt", 64)
    st.regs[1] = cnt
    _add_reg(st, 0, "dst", 0x1000_0000, cnt * bv64(8), True)


register_spec(
    ProofSpec(
        name="mako_bwire_zero_qwords",
        setup=_setup_zero_qwords,
        precond=lambda st: z3.ULE(st.regs[1], bv64(64)),
        loops=(
            LoopInvariant(
                label=".Lbwzq_lp",
                invariant=lambda init, st: z3.And(
                    st.regs[0] == init.regs[0],
                    st.regs[1] == init.regs[1],
                    z3.ULE(st.regs[2], init.regs[1]),
                ),
                variant=lambda init, st: init.regs[1] - st.regs[2],
                havoc_regs=(2,),
                havoc_mem=True,
            ),
        ),
        postcond=lambda init, ret: ret.regs[2] == init.regs[1],
    )
)


# ---------------------------------------------------------------------------
# 2. mako_bwire_w_hdr
# ---------------------------------------------------------------------------


def _setup_w_hdr(st: SymState) -> None:
    mlen = z3.BitVec("whdr_mlen", 64)
    st.regs[3] = mlen
    _add_reg(st, 0, "w", 0x1000_0000, JSON_W_SIZE, True)
    _add_reg(st, 2, "method", 0x2000_0000, mlen, False)
    st.mem = st.mem.store(bv64(0x1000_0000 + JSON_W_CAP), bv64(4096), 8)


register_spec(
    ProofSpec(
        name="mako_bwire_w_hdr",
        setup=_setup_w_hdr,
        precond=lambda st: z3.ULE(st.regs[3], bv64(64)),
        postcond=lambda init, ret: _ok_or_bnd(ret.regs[0]),
        call_handler=_make_call_handler(48, w_is_stack=False),
    )
)


# ---------------------------------------------------------------------------
# 3. mako_bwire_w_hex_bytes
# ---------------------------------------------------------------------------


def _setup_w_hex_bytes(st: SymState) -> None:
    slen = z3.BitVec("whx_slen", 64)
    cap = z3.BitVec("whx_cap", 64)
    cur = z3.BitVec("whx_cur", 64)
    st.regs[2] = slen
    _add_reg(st, 0, "w", 0x1000_0000, JSON_W_SIZE, True)
    _add_reg(st, 1, "src", 0x2000_0000, slen, False)
    st.regions.append(MemRegion("out", bv64(0x3000_0000), cap, writable=True))
    st.mem = st.mem.store(bv64(0x1000_0000 + JSON_W_BUF), bv64(0x3000_0000), 8)
    st.mem = st.mem.store(bv64(0x1000_0000 + JSON_W_CAP), cap, 8)
    st.mem = st.mem.store(bv64(0x1000_0000 + JSON_W_LEN), cur, 8)


register_spec(
    ProofSpec(
        name="mako_bwire_w_hex_bytes",
        setup=_setup_w_hex_bytes,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(BWIRE_MAX_HEX_BYTES + 16)),
            z3.ULE(st.mem.load(bv64(0x1000_0000 + JSON_W_CAP), 8), bv64(4 * 1024 * 1024)),
        ),
        postcond=lambda init, ret: _ok_or_bnd(ret.regs[0]),
        call_handler=_make_call_handler(64, w_is_stack=False),
    )
)


# ---------------------------------------------------------------------------
# 4. mako_bwire_enc_zero_param
# ---------------------------------------------------------------------------


def _setup_enc_zero_param(st: SymState) -> None:
    mlen = z3.BitVec("ezp_mlen", 64)
    cap = z3.BitVec("ezp_cap", 64)
    st.regs[2] = mlen
    st.regs[4] = cap
    _add_reg(st, 1, "method", 0x1000_0000, mlen, False)
    _add_reg(st, 3, "out", 0x2000_0000, cap, True)


register_spec(
    ProofSpec(
        name="mako_bwire_enc_zero_param",
        setup=_setup_enc_zero_param,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(64)),
            z3.ULE(st.regs[4], bv64(65536)),
        ),
        postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[4]),
        call_handler=_make_call_handler(80, w_is_stack=True),
    )
)


# ---------------------------------------------------------------------------
# 5. mako_bwire_extract_result
# ---------------------------------------------------------------------------


def _setup_extract_result(st: SymState) -> None:
    rlen = z3.BitVec("ex_rlen", 64)
    st.regs[1] = rlen
    _add_reg(st, 0, "resp", 0x1000_0000, rlen, False)
    _add_reg(st, 2, "res_off", 0x2000_0000, 8, True)
    _add_reg(st, 3, "res_len", 0x2100_0000, 8, True)
    st.regions.append(MemRegion("rpc_err", bv64(0x2200_0000), bv64(8), writable=True))


register_spec(
    ProofSpec(
        name="mako_bwire_extract_result",
        setup=_setup_extract_result,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[1], bv64(65536)),
            z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(0x2200_0000)),
        ),
        postcond=lambda init, ret: _ok_nf_inv(ret.regs[0]),
        call_handler=_make_call_handler(144),
    )
)


# ---------------------------------------------------------------------------
# 6–7. mako_bwire_obj_get_u64, mako_bwire_obj_get_b256
# ---------------------------------------------------------------------------


def _setup_obj_get(out_sz: int):
    def _s(st: SymState) -> None:
        blen = z3.BitVec(f"og_blen_{out_sz}", 64)
        klen = z3.BitVec(f"og_klen_{out_sz}", 64)
        st.regs[2] = blen
        st.regs[4] = klen
        _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
        _add_reg(st, 3, "key", 0x2000_0000, klen, False)
        _add_reg(st, 5, "out", 0x3000_0000, out_sz, True)

    return _s


for _og_name, _og_sz in (
    ("mako_bwire_obj_get_u64", 8),
    ("mako_bwire_obj_get_b256", 32),
):
    register_spec(
        ProofSpec(
            name=_og_name,
            setup=_setup_obj_get(_og_sz),
            precond=lambda st: z3.And(
                z3.ULE(st.regs[2], bv64(65536)),
                z3.ULE(st.regs[1], st.regs[2]),
                z3.ULE(st.regs[4], bv64(64)),
            ),
            postcond=lambda init, ret: z3.Or(
                ret.regs[0] == bv64(MAKO_OK),
                ret.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
                ret.regs[0] == bv64(MAKO_ERR_INVALID),
                ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ),
            call_handler=_make_call_handler(80),
        )
    )


# ---------------------------------------------------------------------------
# 8–9. mako_bwire_enc_block_number, mako_bwire_enc_blob_base_fee
# ---------------------------------------------------------------------------


def _setup_enc_0p(st: SymState) -> None:
    cap = z3.BitVec("e0_cap", 64)
    st.regs[2] = cap
    _add_reg(st, 1, "out", 0x1000_0000, cap, True)


for _e0_name in ("mako_bwire_enc_block_number", "mako_bwire_enc_blob_base_fee"):
    register_spec(
        ProofSpec(
            name=_e0_name,
            setup=_setup_enc_0p,
            precond=lambda st: z3.ULE(st.regs[2], bv64(65536)),
            postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[2]),
            call_handler=_make_call_handler(16),
        )
    )


# ---------------------------------------------------------------------------
# 10. mako_bwire_enc_get_block_by_number
# ---------------------------------------------------------------------------


def _setup_enc_gbn(st: SymState) -> None:
    cap = z3.BitVec("egbn_cap", 64)
    st.regs[4] = cap
    _add_reg(st, 3, "out", 0x1000_0000, cap, True)


register_spec(
    ProofSpec(
        name="mako_bwire_enc_get_block_by_number",
        setup=_setup_enc_gbn,
        precond=lambda st: z3.ULE(st.regs[4], bv64(65536)),
        postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[4]),
        call_handler=_make_call_handler(80, w_is_stack=True),
    )
)


# ---------------------------------------------------------------------------
# 11. mako_bwire_enc_get_tx_count
# ---------------------------------------------------------------------------


def _setup_enc_txc(st: SymState) -> None:
    cap = z3.BitVec("etxc_cap", 64)
    st.regs[4] = cap
    _add_reg(st, 1, "addr", 0x1000_0000, 20, False)
    _add_reg(st, 3, "out", 0x2000_0000, cap, True)


register_spec(
    ProofSpec(
        name="mako_bwire_enc_get_tx_count",
        setup=_setup_enc_txc,
        precond=lambda st: z3.ULE(st.regs[4], bv64(65536)),
        postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[4]),
        call_handler=_make_call_handler(80, w_is_stack=True),
    )
)


# ---------------------------------------------------------------------------
# 12 & 14. mako_bwire_enc_get_tx_receipt (32B), mako_bwire_enc_eth_call_batcher_hash (20B)
# ---------------------------------------------------------------------------


def _setup_enc_fixed(in_sz: int):
    def _s(st: SymState) -> None:
        cap = z3.BitVec(f"ef_{in_sz}_cap", 64)
        st.regs[3] = cap
        _add_reg(st, 1, "in_bytes", 0x1000_0000, in_sz, False)
        _add_reg(st, 2, "out", 0x2000_0000, cap, True)

    return _s


for _ef_name, _ef_sz in (
    ("mako_bwire_enc_get_tx_receipt", 32),
    ("mako_bwire_enc_eth_call_batcher_hash", 20),
):
    register_spec(
        ProofSpec(
            name=_ef_name,
            setup=_setup_enc_fixed(_ef_sz),
            precond=lambda st: z3.ULE(st.regs[3], bv64(65536)),
            postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[3]),
            call_handler=_make_call_handler(80, w_is_stack=True),
        )
    )


# ---------------------------------------------------------------------------
# 13. mako_bwire_enc_send_raw_tx
# ---------------------------------------------------------------------------


def _setup_enc_srt(st: SymState) -> None:
    rlen = z3.BitVec("esrt_rlen", 64)
    cap = z3.BitVec("esrt_cap", 64)
    st.regs[2] = rlen
    st.regs[4] = cap
    _add_reg(st, 1, "rlp", 0x1000_0000, rlen, False)
    _add_reg(st, 3, "out", 0x2000_0000, cap, True)


register_spec(
    ProofSpec(
        name="mako_bwire_enc_send_raw_tx",
        setup=_setup_enc_srt,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(BWIRE_MAX_HEX_BYTES)),
            z3.ULE(st.regs[4], bv64(4 * 1024 * 1024)),
        ),
        postcond=lambda init, ret: _len_or_bnd(ret.regs[0], init.regs[4]),
        call_handler=_make_call_handler(80, w_is_stack=True),
    )
)


# ---------------------------------------------------------------------------
# 15–17. mako_bwire_dec_{u64_result,b256_result,batcher_hash}
# ---------------------------------------------------------------------------


def _setup_dec_simple(out_sz: int):
    def _s(st: SymState) -> None:
        rlen = z3.BitVec(f"ds_{out_sz}_rlen", 64)
        st.regs[1] = rlen
        _add_reg(st, 0, "resp", 0x1000_0000, rlen, False)
        _add_reg(st, 2, "out", 0x2000_0000, out_sz, True)
        st.regions.append(MemRegion("rpc_err", bv64(0x3000_0000), bv64(8), writable=True))

    return _s


for _ds_name, _ds_sz in (
    ("mako_bwire_dec_u64_result", 8),
    ("mako_bwire_dec_b256_result", 32),
    ("mako_bwire_dec_batcher_hash", 20),
):
    register_spec(
        ProofSpec(
            name=_ds_name,
            setup=_setup_dec_simple(_ds_sz),
            precond=lambda st: z3.And(
                z3.ULE(st.regs[1], bv64(65536)),
                z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(0x3000_0000)),
            ),
            postcond=lambda init, ret: _ok_nf_inv(ret.regs[0]),
            call_handler=_make_call_handler(64),
        )
    )


# ---------------------------------------------------------------------------
# 18. mako_bwire_parse_tx_elem
# ---------------------------------------------------------------------------


def _setup_parse_tx_elem(st: SymState) -> None:
    blen = z3.BitVec("pte_blen", 64)
    st.regs[3] = blen
    _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
    _add_reg(st, 4, "out32", 0x2000_0000, 32, True)


register_spec(
    ProofSpec(
        name="mako_bwire_parse_tx_elem",
        setup=_setup_parse_tx_elem,
        precond=lambda st: z3.ULE(st.regs[3], bv64(65536)),
        postcond=lambda init, ret: _ok_or_inv(ret.regs[0]),
        call_handler=_make_call_handler(64),
    )
)


# ---------------------------------------------------------------------------
# 19. mako_bwire_parse_block_txs (loop over JSON array with strict progress)
# ---------------------------------------------------------------------------


def _setup_parse_block_txs(st: SymState) -> None:
    blen = z3.BitVec("pbt_blen", 64)
    maxh = z3.BitVec("pbt_maxh", 64)
    st.regs[2] = blen
    st.regs[4] = maxh
    _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
    st.regions.append(MemRegion("txh", bv64(0x2000_0000), maxh * bv64(32), writable=True))
    _add_reg(st, 5, "tot", 0x3000_0000, 8, True)
    _add_reg(st, 6, "sto", 0x3100_0000, 8, True)


def _inv_parse_block_txs(init: SymState, st: SymState) -> z3.BoolRef:
    sp = init.sp - bv64(128)
    return z3.And(
        st.sp == sp,
        st.mem.load(sp, 8) == init.regs[29],
        st.mem.load(sp + bv64(8), 8) == init.regs[30],
        st.mem.load(sp + bv64(16), 8) == init.regs[19],
        st.mem.load(sp + bv64(24), 8) == init.regs[20],
        st.mem.load(sp + bv64(32), 8) == init.regs[21],
        st.mem.load(sp + bv64(40), 8) == init.regs[22],
        st.mem.load(sp + bv64(48), 8) == init.regs[23],
        st.mem.load(sp + bv64(56), 8) == init.regs[24],
        st.mem.load(sp + bv64(64), 8) == init.regs[25],
        st.mem.load(sp + bv64(72), 8) == init.regs[26],
        st.mem.load(sp + bv64(80), 8) == init.regs[27],
        st.mem.load(sp + bv64(88), 8) == init.regs[28],
        st.regs[19] == init.regs[0],
        st.regs[20] == init.regs[2],
        st.regs[21] == init.regs[3],
        st.regs[22] == init.regs[4],
        st.regs[23] == init.regs[5],
        st.regs[24] == init.regs[6],
        z3.ULE(st.regs[26], st.regs[22]),
        z3.ULE(st.regs[27], st.regs[20]),
    )


register_spec(
    ProofSpec(
        name="mako_bwire_parse_block_txs",
        setup=_setup_parse_block_txs,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(65536)),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[4], bv64(1024)),
            z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(0x2000_0000)),
        ),
        loops=(
            LoopInvariant(
                label=".Lbwpt_lp",
                invariant=_inv_parse_block_txs,
                variant=lambda init, st: st.regs[20] - st.regs[27],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda init, ret: _ok_or_inv(ret.regs[0]),
        call_handler=_make_call_handler(128),
    )
)


# ---------------------------------------------------------------------------
# 20–21. mako_bwire_parse_block_req_fields, mako_bwire_parse_block_opt_fields
# ---------------------------------------------------------------------------


def _setup_blk_req(st: SymState) -> None:
    blen = z3.BitVec("pbr_blen", 64)
    st.regs[2] = blen
    _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
    _add_reg(st, 3, "blk", 0x2000_0000, BWIRE_BLK_SIZE, True)


register_spec(
    ProofSpec(
        name="mako_bwire_parse_block_req_fields",
        setup=_setup_blk_req,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(65536)),
            z3.ULE(st.regs[1], st.regs[2]),
        ),
        postcond=lambda init, ret: _ok_or_inv(ret.regs[0]),
        call_handler=_make_call_handler(64),
    )
)


def _setup_blk_opt(st: SymState) -> None:
    blen = z3.BitVec("pbo_blen", 64)
    maxh = z3.BitVec("pbo_maxh", 64)
    st.regs[2] = blen
    st.regs[5] = maxh
    _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
    _add_reg(st, 3, "blk", 0x2000_0000, BWIRE_BLK_SIZE, True)
    st.regions.append(MemRegion("txh", bv64(0x3000_0000), maxh * bv64(32), writable=True))


register_spec(
    ProofSpec(
        name="mako_bwire_parse_block_opt_fields",
        setup=_setup_blk_opt,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(65536)),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[5], bv64(1024)),
            z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(0x3000_0000)),
        ),
        postcond=lambda init, ret: _ok_or_inv(ret.regs[0]),
        call_handler=_make_call_handler(96),
    )
)


# ---------------------------------------------------------------------------
# 22. mako_bwire_dec_block_by_number
# ---------------------------------------------------------------------------


def _setup_dec_block(st: SymState) -> None:
    rlen = z3.BitVec("dbn_rlen", 64)
    maxh = z3.BitVec("dbn_maxh", 64)
    st.regs[1] = rlen
    st.regs[4] = maxh
    _add_reg(st, 0, "resp", 0x1000_0000, rlen, False)
    _add_reg(st, 2, "blk", 0x2000_0000, BWIRE_BLK_SIZE, True)
    st.regions.append(MemRegion("txh", bv64(0x3000_0000), maxh * bv64(32), writable=True))
    st.regions.append(MemRegion("rpc_err", bv64(0x4000_0000), bv64(8), writable=True))


register_spec(
    ProofSpec(
        name="mako_bwire_dec_block_by_number",
        setup=_setup_dec_block,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[1], bv64(65536)),
            z3.ULE(st.regs[4], bv64(1024)),
            z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(0x3000_0000)),
            z3.Or(st.regs[5] == bv64(0), st.regs[5] == bv64(0x4000_0000)),
        ),
        postcond=lambda init, ret: _ok_nf_inv(ret.regs[0]),
        call_handler=_make_call_handler(96),
    )
)


# ---------------------------------------------------------------------------
# 23–24. mako_bwire_parse_rcpt_core, mako_bwire_dec_tx_receipt
# ---------------------------------------------------------------------------


def _setup_rcpt_core(st: SymState) -> None:
    blen = z3.BitVec("prc_blen", 64)
    st.regs[2] = blen
    _add_reg(st, 0, "buf", 0x1000_0000, blen, False)
    _add_reg(st, 3, "rcpt", 0x2000_0000, BWIRE_RCPT_SIZE, True)


register_spec(
    ProofSpec(
        name="mako_bwire_parse_rcpt_core",
        setup=_setup_rcpt_core,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(65536)),
            z3.ULE(st.regs[1], st.regs[2]),
        ),
        postcond=lambda init, ret: _ok_or_inv(ret.regs[0]),
        call_handler=_make_call_handler(64),
    )
)


def _setup_dec_rcpt(st: SymState) -> None:
    rlen = z3.BitVec("drc_rlen", 64)
    st.regs[1] = rlen
    _add_reg(st, 0, "resp", 0x1000_0000, rlen, False)
    _add_reg(st, 2, "rcpt", 0x2000_0000, BWIRE_RCPT_SIZE, True)
    st.regions.append(MemRegion("rpc_err", bv64(0x3000_0000), bv64(8), writable=True))


register_spec(
    ProofSpec(
        name="mako_bwire_dec_tx_receipt",
        setup=_setup_dec_rcpt,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[1], bv64(65536)),
            z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(0x3000_0000)),
        ),
        postcond=lambda init, ret: _ok_nf_inv(ret.regs[0]),
        call_handler=_make_call_handler(80),
    )
)
