"""100% formal machine-code proofs for src/execution/evm/fast_ops_v5.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_FRAME_SIZE = 304
EVM_ENV_SIZE = 224

EVM_SPEC_ECOTONE = 3

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_GAS_REM = 48
EVM_F_PC = 96
EVM_F_SPEC_ID = 184
EVM_F_ENV_PTR = 280

EVM_ENV_BLOBS_PTR = 208
EVM_ENV_BLOBS_LEN = 216

EVM_GAS_VERYLOW = 3
EVM_GAS_LOW = 5
EVM_GAS_MID = 8
EVM_GAS_EXP_BASE = 10
EVM_GAS_EXP_BYTE = 50


def _disjoint(p1, sz1, p2, sz2):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _pairwise_disjoint(items):
    conds = []
    for i in range(len(items)):
        p1, s1 = items[i]
        conds.append(z3.ULE(p1, p1 + s1))
        for j in range(i + 1, len(items)):
            p2, s2 = items[j]
            conds.append(_disjoint(p1, s1, p2, s2))
    return z3.And(*conds)


def _be64(w: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, w) for i in range(8)])


def _u256_load(mem, addr: z3.BitVecRef, extra_conds) -> z3.BitVecRef:
    w0 = mem.load(addr, 8, extra_conds=extra_conds)
    w1 = mem.load(addr + bv64(8), 8, extra_conds=extra_conds)
    w2 = mem.load(addr + bv64(16), 8, extra_conds=extra_conds)
    w3 = mem.load(addr + bv64(24), 8, extra_conds=extra_conds)
    return z3.Concat(w3, w2, w1, w0)


def _u64_byte_len(x: z3.BitVecRef) -> z3.BitVecRef:
    """Exact EIP-160 byte length of non-zero 64-bit integer x (in 1..8)."""
    res = bv64(1)
    for n in range(2, 9):
        res = z3.If(z3.UGE(x, bv64(1 << (8 * (n - 1)))), bv64(n), res)
    return res


def _pre_fast_stack(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        _pairwise_disjoint([(f, bv64(EVM_FRAME_SIZE)), (sp, bv64(EVM_STACK_BYTES))]),
    )


def _setup_fast_binop(st: SymState, pfx: str) -> None:
    f = st.regs[0]
    sp = z3.BitVec(f"{pfx}_stack_ptr", 64)
    slen = z3.BitVec(f"{pfx}_stack_len", 64)
    gas = z3.BitVec(f"{pfx}_gas_rem", 64)
    pc = z3.BitVec(f"{pfx}_pc", 64)
    a0, a1, a2, a3 = [z3.BitVec(f"{pfx}_a{k}", 64) for k in range(4)]
    b0, b1, b2, b3 = [z3.BitVec(f"{pfx}_b{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "a0": a0, "a1": a1, "a2": a2, "a3": a3,
        "b0": b0, "b1": b1, "b2": b2, "b3": b3,
    })
    st.mem = (
        st.mem.store(sec_addr, b0, 8)
        .store(sec_addr + bv64(8), b1, 8)
        .store(sec_addr + bv64(16), b2, 8)
        .store(sec_addr + bv64(24), b3, 8)
        .store(top_addr, a0, 8)
        .store(top_addr + bv64(8), a1, 8)
        .store(top_addr + bv64(16), a2, 8)
        .store(top_addr + bv64(24), a3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


# --- 1. mako_evm_fast_sdivmod_op (SDIV 0x05, SMOD 0x07, 64-bit signed fast path) ---

def _post_fast_sdivmod(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    a0, a1, a2, a3 = [e.sym_addrs[f"a{k}"] for k in range(4)]
    b0, b1, b2, b3 = [e.sym_addrs[f"b{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    sx_a = a0 >> 63
    sx_b = b0 >> 63
    a_fits = z3.And(a1 == sx_a, a2 == sx_a, a3 == sx_a)
    b_fits = z3.And(b1 == sx_b, b2 == sx_b, b3 == sx_b)
    is_hit = z3.And(
        z3.Or(op == bv64(0x05), op == bv64(0x07)),
        z3.UGE(gas, bv64(EVM_GAS_LOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        a_fits, b_fits,
        a0 != bv64(0x8000000000000000),
    )
    is_zero = z3.And(is_hit, b0 == bv64(0))
    is_sdiv = z3.And(is_hit, b0 != bv64(0), op == bv64(0x05))
    is_smod = z3.And(is_hit, b0 != bv64(0), op == bv64(0x07))

    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    q = a0 / b0
    rem = a0 - q * b0
    out_val = _u256_load(r.mem, sec_addr, [is_hit])
    hdr = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_LOW),
        r_slen == slen - bv64(1),
        r_pc == pc + bv64(1),
    )
    zero_post = z3.And(hdr, out_val == z3.BitVecVal(0, 256))
    sdiv_post = z3.And(hdr, out_val == z3.SignExt(192, q))
    smod_post = z3.And(hdr, out_val == z3.SignExt(192, rem))
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(
        is_zero, zero_post,
        z3.If(is_sdiv, sdiv_post, z3.If(is_smod, smod_post, miss_post)),
    )


register_spec(ProofSpec(
    name="mako_evm_fast_sdivmod_op",
    setup=lambda st: _setup_fast_binop(st, "fsdm"),
    precond=_pre_fast_stack,
    postcond=_post_fast_sdivmod,
))


# --- 2. mako_evm_fast_mod3_op (ADDMOD 0x08, MULMOD 0x09) ---

def _setup_fast_mod3(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fm3_stack_ptr", 64)
    slen = z3.BitVec("fm3_stack_len", 64)
    gas = z3.BitVec("fm3_gas_rem", 64)
    pc = z3.BitVec("fm3_pc", 64)
    a0, a1, a2, a3 = [z3.BitVec(f"fm3_a{k}", 64) for k in range(4)]
    b0, b1, b2, b3 = [z3.BitVec(f"fm3_b{k}", 64) for k in range(4)]
    n0, n1, n2, n3 = [z3.BitVec(f"fm3_n{k}", 64) for k in range(4)]
    sec_addr = sp + ((slen - bv64(2)) << 5)
    top_addr = sec_addr + bv64(32)
    thd_addr = sec_addr - bv64(32)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "a0": a0, "a1": a1, "a2": a2, "a3": a3,
        "b0": b0, "b1": b1, "b2": b2, "b3": b3,
        "n0": n0, "n1": n1, "n2": n2, "n3": n3,
    })
    st.mem = (
        st.mem.store(thd_addr, n0, 8)
        .store(thd_addr + bv64(8), n1, 8)
        .store(thd_addr + bv64(16), n2, 8)
        .store(thd_addr + bv64(24), n3, 8)
        .store(sec_addr, b0, 8)
        .store(sec_addr + bv64(8), b1, 8)
        .store(sec_addr + bv64(16), b2, 8)
        .store(sec_addr + bv64(24), b3, 8)
        .store(top_addr, a0, 8)
        .store(top_addr + bv64(8), a1, 8)
        .store(top_addr + bv64(16), a2, 8)
        .store(top_addr + bv64(24), a3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _post_fast_mod3(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    a0, a1, a2, a3 = [e.sym_addrs[f"a{k}"] for k in range(4)]
    b0, b1, b2, b3 = [e.sym_addrs[f"b{k}"] for k in range(4)]
    n0, n1, n2, n3 = [e.sym_addrs[f"n{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    u64_ok = z3.And(
        (a1 | a2 | a3) == bv64(0),
        (b1 | b2 | b3) == bv64(0),
        (n1 | n2 | n3) == bv64(0),
    )
    base_ok = z3.And(
        z3.Or(op == bv64(0x08), op == bv64(0x09)),
        z3.UGE(gas, bv64(EVM_GAS_MID)),
        z3.UGE(slen, bv64(3)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        u64_ok,
    )
    is_zero = z3.And(base_ok, n0 == bv64(0))
    sum64 = a0 + b0
    is_add = z3.And(base_ok, n0 != bv64(0), op == bv64(0x08), z3.UGE(sum64, a0))
    is_mul = z3.And(base_ok, n0 != bv64(0), op == bv64(0x09), z3.LShR(a0 | b0, 32) == bv64(0))
    is_hit = z3.Or(is_zero, is_add, is_mul)

    thd_addr = sp + ((slen - bv64(2)) << 5) - bv64(32)
    out_val = _u256_load(r.mem, thd_addr, [is_hit])
    hdr = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_MID),
        r_slen == slen - bv64(2),
        r_pc == pc + bv64(1),
    )
    add_rem = sum64 - z3.UDiv(sum64, n0) * n0
    prod64 = a0 * b0
    mul_rem = prod64 - z3.UDiv(prod64, n0) * n0
    zero_post = z3.And(hdr, out_val == z3.BitVecVal(0, 256))
    add_post = z3.And(hdr, out_val == z3.ZeroExt(192, add_rem))
    mul_post = z3.And(hdr, out_val == z3.ZeroExt(192, mul_rem))
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_add, add_post, z3.If(is_mul, mul_post, miss_post)))


register_spec(ProofSpec(
    name="mako_evm_fast_mod3_op",
    setup=_setup_fast_mod3,
    precond=_pre_fast_stack,
    postcond=_post_fast_mod3,
))


# --- 3. mako_evm_fast_signextend_op (SIGNEXTEND 0x0B, full 256-bit pure leaf) ---

def _post_fast_signextend(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    # a = top (b = byte index), b = second (x = value to sign-extend)
    b0, b1, b2, b3 = [e.sym_addrs[f"a{k}"] for k in range(4)]
    x0, x1, x2, x3 = [e.sym_addrs[f"b{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_hit = z3.And(
        op == bv64(0x0B),
        z3.UGE(gas, bv64(EVM_GAS_LOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    x256 = z3.Concat(x3, x2, x1, x0)
    sh256 = z3.ZeroExt(192, bv64(248) - (b0 << 3))
    ext256 = (x256 << sh256) >> sh256
    in_range = z3.And((b1 | b2 | b3) == bv64(0), z3.ULT(b0, bv64(31)))
    expected = z3.If(in_range, ext256, x256)

    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_LOW),
        r_slen == slen - bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_hit]) == expected,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_signextend_op",
    setup=lambda st: _setup_fast_binop(st, "fse"),
    precond=_pre_fast_stack,
    postcond=_post_fast_signextend,
))


# --- 4. mako_evm_fast_exp_op (EXP 0x0A, EIP-160 pure-leaf fast path) ---

def _post_fast_exp(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    # a = top (base), b = second (exp)
    a0, a1, a2, a3 = [e.sym_addrs[f"a{k}"] for k in range(4)]
    e0, e1, e2, e3 = [e.sym_addrs[f"b{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    gas60 = bv64(EVM_GAS_EXP_BASE + EVM_GAS_EXP_BYTE)
    base_ok = z3.And(
        op == bv64(0x0A),
        z3.UGE(gas, bv64(EVM_GAS_EXP_BASE)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        (e1 | e2 | e3) == bv64(0),
    )
    base_u64 = (a1 | a2 | a3) == bv64(0)
    b01_cost = bv64(EVM_GAS_EXP_BASE) + _u64_byte_len(e0) * bv64(EVM_GAS_EXP_BYTE)

    is_e0 = z3.And(base_ok, e0 == bv64(0))
    is_e1 = z3.And(base_ok, e0 == bv64(1), z3.UGE(gas, gas60))
    is_b01 = z3.And(
        base_ok, e0 != bv64(0), e0 != bv64(1), base_u64,
        z3.ULE(a0, bv64(1)), z3.UGE(gas, b01_cost),
    )
    is_e2 = z3.And(
        base_ok, e0 == bv64(2), base_u64, z3.UGT(a0, bv64(1)), z3.UGE(gas, gas60),
    )
    is_pow2 = z3.And(
        base_ok, z3.UGE(e0, bv64(3)), z3.ULT(e0, bv64(256)),
        base_u64, a0 == bv64(2), z3.UGE(gas, gas60),
    )
    is_hit = z3.Or(is_e0, is_e1, is_b01, is_e2, is_pow2)

    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    out_val = _u256_load(r.mem, sec_addr, [is_hit])
    cost = z3.If(is_e0, bv64(EVM_GAS_EXP_BASE), z3.If(is_b01, b01_cost, gas60))
    sq128 = z3.ZeroExt(64, a0) * z3.ZeroExt(64, a0)
    pow2_val = z3.BitVecVal(1, 256) << z3.ZeroExt(192, e0)
    exp_val = z3.If(
        is_e0, z3.BitVecVal(1, 256),
        z3.If(
            is_e1, z3.Concat(a3, a2, a1, a0),
            z3.If(
                is_b01, z3.ZeroExt(192, a0),
                z3.If(is_e2, z3.ZeroExt(128, sq128), pow2_val),
            ),
        ),
    )
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - cost,
        r_slen == slen - bv64(1),
        r_pc == pc + bv64(1),
        out_val == exp_val,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_exp_op",
    setup=lambda st: _setup_fast_binop(st, "fex"),
    precond=_pre_fast_stack,
    postcond=_post_fast_exp,
))


# --- 5. mako_evm_fast_blobhash_op (BLOBHASH 0x49, Ecotone+ pure leaf) ---

def _setup_fast_blobhash(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fbh_stack_ptr", 64)
    slen = z3.BitVec("fbh_stack_len", 64)
    gas = z3.BitVec("fbh_gas_rem", 64)
    pc = z3.BitVec("fbh_pc", 64)
    spec = z3.BitVec("fbh_spec", 64)
    env = z3.BitVec("fbh_env_ptr", 64)
    bptr = z3.BitVec("fbh_blobs_ptr", 64)
    blen = z3.BitVec("fbh_blobs_len", 64)
    i0, i1, i2, i3 = [z3.BitVec(f"fbh_i{k}", 64) for k in range(4)]
    h0, h1, h2, h3 = [z3.BitVec(f"fbh_h{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    baddr = bptr + (i0 << 5)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc, "spec": spec,
        "env_ptr": env, "blobs_ptr": bptr, "blobs_len": blen,
        "i0": i0, "i1": i1, "i2": i2, "i3": i3,
        "h0": h0, "h1": h1, "h2": h2, "h3": h3,
    })
    st.mem = (
        st.mem.store(baddr, h0, 8)
        .store(baddr + bv64(8), h1, 8)
        .store(baddr + bv64(16), h2, 8)
        .store(baddr + bv64(24), h3, 8)
        .store(top_addr, i0, 8)
        .store(top_addr + bv64(8), i1, 8)
        .store(top_addr + bv64(16), i2, 8)
        .store(top_addr + bv64(24), i3, 8)
        .store(env + bv64(EVM_ENV_BLOBS_PTR), bptr, 8)
        .store(env + bv64(EVM_ENV_BLOBS_LEN), blen, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_SPEC_ID), spec, 8)
        .store(f + bv64(EVM_F_ENV_PTR), env, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("env", env, bv64(EVM_ENV_SIZE), writable=False))
    st.regions.append(MemRegion("blobs", bptr, blen << 5, writable=False))


def _pre_fast_blobhash(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    env = st.sym_addrs["env_ptr"]
    bptr = st.sym_addrs["blobs_ptr"]
    blen = st.sym_addrs["blobs_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(blen, bv64(1 << 30)),
        _pairwise_disjoint([
            (f, bv64(EVM_FRAME_SIZE)),
            (sp, bv64(EVM_STACK_BYTES)),
            (env, bv64(EVM_ENV_SIZE)),
            (bptr, blen << 5),
        ]),
    )


def _post_fast_blobhash(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    spec = e.sym_addrs["spec"]
    env = e.sym_addrs["env_ptr"]
    bptr = e.sym_addrs["blobs_ptr"]
    blen = e.sym_addrs["blobs_len"]
    i0, i1, i2, i3 = [e.sym_addrs[f"i{k}"] for k in range(4)]
    h0, h1, h2, h3 = [e.sym_addrs[f"h{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    base_ok = z3.And(
        op == bv64(0x49),
        z3.UGE(spec, bv64(EVM_SPEC_ECOTONE)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(1)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        env != bv64(0),
    )
    i_hi = i1 | i2 | i3
    is_zero = z3.And(base_ok, z3.Or(i_hi != bv64(0), z3.UGE(i0, blen)))
    is_inb = z3.And(
        base_ok, i_hi == bv64(0), z3.ULT(i0, blen),
        bptr != bv64(0), z3.LShR(blen, 24) == bv64(0),
    )
    is_hit = z3.Or(is_zero, is_inb)

    top_addr = sp + ((slen - bv64(1)) << 5)
    out_val = _u256_load(r.mem, top_addr, [is_hit])
    be_hash = z3.Concat(_be64(h0), _be64(h1), _be64(h2), _be64(h3))
    hdr = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen,
        r_pc == pc + bv64(1),
    )
    zero_post = z3.And(hdr, out_val == z3.BitVecVal(0, 256))
    inb_post = z3.And(hdr, out_val == be_hash)
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_inb, inb_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_blobhash_op",
    setup=_setup_fast_blobhash,
    precond=_pre_fast_blobhash,
    postcond=_post_fast_blobhash,
))


# --- 6. mako_evm_fast_arith_hi (sub-dispatcher 0x05, 0x07..0x0B) ---

_FAST_ARITH_HI_TARGETS = {
    "mako_evm_fast_sdivmod_op",
    "mako_evm_fast_mod3_op",
    "mako_evm_fast_exp_op",
    "mako_evm_fast_signextend_op",
}


def _ch_fast_arith_hi(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target not in _FAST_ARITH_HI_TARGETS:
        raise AssertionError(f"unexpected call target {target}")
    check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fah_0x{st.pc:x}")
    clobber_caller_saved(st, f"fah_{st.steps}")
    hit = z3.BitVec(f"fah_h_{st.steps}", 64)
    st.path_conds.append(z3.Or(hit == bv64(0), hit == bv64(1)))
    st.regs[0] = hit


register_spec(ProofSpec(
    name="mako_evm_fast_arith_hi",
    setup=lambda st: st.regions.append(
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True)
    ),
    call_handler=_ch_fast_arith_hi,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
