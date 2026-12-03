"""100% formal machine-code proofs for src/proof/host/rpc_provider.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_FULL = bv64(-14)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _in_buf(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = addr - reg.base
    return z3.Implies(
        length != bv64(0),
        z3.And(z3.ULE(off, reg.length), z3.ULE(length, reg.length - off)),
    )


def _check_sym_range(
    st: SymState,
    addr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    label: str,
) -> None:
    cands = []
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        cands.append(_in_buf(addr, length, reg))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((label, z3.Implies(pcond, z3.Or(*cands))))


def _rpc_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_hex_encode":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        dst_a, src_a, n = st.regs[0], st.regs[1], st.regs[2]
        breg, sreg = st.regions[1], st.regions[2]
        n2 = n << bv64(1)
        obligations.append((
            f"he_d_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(_in_buf(dst_a, n2, breg), _in_buf(src_a, n, sreg))),
        ))
        clobber_caller_saved(st, f"he_{st.steps}")
        st.regs[0] = n2
        return
    if target == "mako_hex_decode":
        half = z3.LShR(st.regs[2], 1)
        _check_sym_range(st, st.regs[0], half, True, obligations, f"hd_d_0x{st.pc:x}")
        _check_sym_range(st, st.regs[1], st.regs[2], False, obligations, f"hd_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"hd_{st.steps}")
        res = z3.BitVec(f"hd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == half, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_json_w_init":
        check_mem_access(st, st.regs[0], 24, True, obligations, f"jwi_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"jwi_{st.steps}")
        return
    if target in ("mako_json_w_raw", "mako_json_w_u64", "mako_json_w_hex_u64",
                  "mako_json_w_byte", "mako_proof_rpc_w_hdr"):
        check_mem_access(st, st.regs[0], 24, True, obligations, f"jw_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"jw_{st.steps}")
        res = z3.BitVec(f"jw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_BOUNDS))
        st.regs[0] = res
        return
    if target == "mako_proof_rpc_w_hex_bytes":
        check_mem_access(st, st.regs[0], 24, True, obligations, f"whb_w_0x{st.pc:x}")
        _check_sym_range(st, st.regs[1], st.regs[2], False, obligations, f"whb_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"whb_{st.steps}")
        res = z3.BitVec(f"whb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_BOUNDS))
        st.regs[0] = res
        return
    if target == "mako_json_obj_get":
        off_p, len_p = st.regs[5], st.regs[6]
        check_mem_access(st, off_p, 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, len_p, 8, True, obligations, f"jog_l_0x{st.pc:x}")
        st.mem = st.mem.store(off_p, z3.BitVec(f"jog_off_{st.steps}", 64), 8)
        st.mem = st.mem.store(len_p, z3.BitVec(f"jog_len_{st.steps}", 64), 8)
        clobber_caller_saved(st, f"jog_{st.steps}")
        res = z3.BitVec(f"jog_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_NOT_FOUND,
            res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_rpc_req_code":
        len_p = st.regs[5]
        check_mem_access(st, st.regs[1], 20, False, obligations, f"rc_a_0x{st.pc:x}")
        _check_sym_range(st, st.regs[3], st.regs[4], True, obligations, f"rc_o_0x{st.pc:x}")
        check_mem_access(st, len_p, 8, True, obligations, f"rc_l_0x{st.pc:x}")
        st.mem = st.mem.store(len_p, z3.BitVec(f"rc_len_{st.steps}", 64), 8)
        clobber_caller_saved(st, f"rc_{st.steps}")
        res = z3.BitVec(f"rc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_BOUNDS))
        st.regs[0] = res
        return
    if target == "mako_proof_rpc_parse_hex_field":
        len_p = st.regs[6]
        _check_sym_range(st, st.regs[0], st.regs[1], False, obligations, f"ph_j_0x{st.pc:x}")
        _check_sym_range(st, st.regs[4], st.regs[5], True, obligations, f"ph_o_0x{st.pc:x}")
        check_mem_access(st, len_p, 8, True, obligations, f"ph_l_0x{st.pc:x}")
        st.mem = st.mem.store(len_p, z3.BitVec(f"ph_len_{st.steps}", 64), 8)
        clobber_caller_saved(st, f"ph_{st.steps}")
        res = z3.BitVec(f"ph_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_NOT_FOUND,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_rpc_decode_quoted_hex":
        _check_sym_range(st, st.regs[0], st.regs[1], False, obligations, f"dqh_s_0x{st.pc:x}")
        _check_sym_range(st, st.regs[2], st.regs[3], True, obligations, f"dqh_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"dqh_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"dqh_{st.steps}")
        res = z3.BitVec(f"dqh_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_host_put_keccak":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"pk_s_0x{st.pc:x}")
        _check_sym_range(st, st.regs[1], st.regs[2], False, obligations, f"pk_v_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"pk_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"pk_{st.steps}")
        res = z3.BitVec(f"pk_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "__indirect_x8":
        clobber_caller_saved(st, f"i8_{st.steps}")
        st.regs[0] = z3.BitVec(f"i8_r_{st.steps}", 64)
        return
    raise AssertionError(f"unexpected target {target}")


# --- 1. mako_proof_rpc_w_hex_bytes ---

_RWH_BUF = z3.BitVec("rwh_buf", 64)
_RWH_CAP = z3.BitVec("rwh_cap", 64)
_RWH_CUR = z3.BitVec("rwh_cur", 64)


def _setup_w_hex_bytes(st: SymState) -> None:
    w, src, length = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("w", w, bv64(24), writable=True),
        MemRegion("buf", _RWH_BUF, _RWH_CAP, writable=True),
        MemRegion("src", src, length, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(_RWH_CAP, bv64(1 << 30)),
        z3.ULE(_RWH_CUR, _RWH_CAP),
        _disjoint(w, bv64(24), _RWH_BUF, _RWH_CAP),
        _disjoint(w, bv64(24), src, length),
        _disjoint(_RWH_BUF, _RWH_CAP, src, length),
    ])


def _pre_w_hex_bytes(st: SymState) -> z3.BoolRef:
    w = st.regs[0]
    return z3.And(
        load_le(st.mem, w + bv64(0), 8) == _RWH_BUF,
        load_le(st.mem, w + bv64(8), 8) == _RWH_CAP,
        load_le(st.mem, w + bv64(16), 8) == _RWH_CUR,
    )


def _post_w_hex_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    w, length = e.regs[0], e.regs[2]
    need = (length << bv64(1)) + bv64(4)
    fits = z3.And(z3.ULT(length, bv64(0x40000000)), z3.ULE(need, _RWH_CAP - _RWH_CUR))
    return z3.If(
        fits,
        z3.And(r.regs[0] == _MAKO_OK, load_le(r.mem, w + bv64(16), 8) == _RWH_CUR + need),
        r.regs[0] == _MAKO_ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_proof_rpc_w_hex_bytes",
    setup=_setup_w_hex_bytes,
    precond=_pre_w_hex_bytes,
    call_handler=_rpc_call,
    postcond=_post_w_hex_bytes,
))


# --- 2. mako_proof_rpc_w_hdr ---

register_spec(ProofSpec(
    name="mako_proof_rpc_w_hdr",
    setup=lambda st: (
        st.regions.append(MemRegion("w", st.regs[0], bv64(24), writable=True)),
        st.regions.append(MemRegion("mid", st.regs[2], st.regs[3], writable=False)),
    ),
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_BOUNDS),
))


# --- 3. mako_proof_rpc_req_block ---

register_spec(ProofSpec(
    name="mako_proof_rpc_req_block",
    setup=lambda st: (
        st.regions.append(MemRegion("out", st.regs[2], st.regs[3], writable=True)),
        st.regions.append(MemRegion("out_len", st.regs[4], bv64(8), writable=True)),
    ),
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_BOUNDS),
))


# --- 4. mako_proof_rpc_req_code ---

register_spec(ProofSpec(
    name="mako_proof_rpc_req_code",
    setup=lambda st: (
        st.regions.append(MemRegion("addr", st.regs[1], bv64(20), writable=False)),
        st.regions.append(MemRegion("out", st.regs[3], st.regs[4], writable=True)),
        st.regions.append(MemRegion("out_len", st.regs[5], bv64(8), writable=True)),
    ),
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_BOUNDS),
))


# --- 5. mako_proof_rpc_req_proof ---

register_spec(ProofSpec(
    name="mako_proof_rpc_req_proof",
    setup=lambda st: (
        st.regions.append(MemRegion("addr", st.regs[1], bv64(20), writable=False)),
        st.regions.append(MemRegion("slot", st.regs[2], bv64(32), writable=False)),
        st.regions.append(MemRegion("out", st.regs[4], st.regs[5], writable=True)),
        st.regions.append(MemRegion("out_len", st.regs[6], bv64(8), writable=True)),
    ),
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_BOUNDS),
))


# --- 6a. mako_proof_rpc_decode_quoted_hex ---

def _setup_decode_quoted(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[0], st.regs[0] + st.regs[1]))
    st.path_conds.append(z3.ULE(st.regs[2], st.regs[2] + st.regs[3]))
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], st.regs[3], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[4], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_proof_rpc_decode_quoted_hex",
    setup=_setup_decode_quoted,
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_BOUNDS,
    ),
))


# --- 6b. mako_proof_rpc_parse_hex_field ---

def _setup_parse_hex(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[5], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[0], st.regs[0] + st.regs[1]))
    st.path_conds.append(z3.ULE(st.regs[4], st.regs[4] + st.regs[5]))
    st.regions.append(MemRegion("json", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("field", st.regs[2], st.regs[3], writable=False))
    st.regions.append(MemRegion("out", st.regs[4], st.regs[5], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[6], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_proof_rpc_parse_hex_field",
    setup=_setup_parse_hex,
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS, r.regs[0] == _MAKO_ERR_NOT_FOUND,
    ),
))


# --- 7. mako_proof_rpc_fetch_code_to_store ---

def _setup_fetch_code(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[6], bv64(0x10000000)))
    st.path_conds.append(z3.ULE(st.regs[5], st.regs[5] + st.regs[6]))
    st.regions.append(MemRegion("rpc_vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("addr", st.regs[2], bv64(20), writable=False))
    st.regions.append(MemRegion("store", st.regs[4], bv64(48), writable=True))
    st.regions.append(MemRegion("scratch", st.regs[5], st.regs[6], writable=True))
    st.regions.append(MemRegion("out_hash", st.regs[7], bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_proof_rpc_fetch_code_to_store",
    setup=_setup_fetch_code,
    call_handler=_rpc_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS, r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_NOT_FOUND, r.regs[0] == _MAKO_ERR_FULL,
    ),
))
