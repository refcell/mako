"""100% formal machine-code proofs for src/execution/evm/fast_ops.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64
from spec_api import ProofSpec, register_spec
from typing import List, Tuple
from aarch64_sem import check_mem_access
from spec_api import clobber_caller_saved

EVM_FRAME_SIZE = 304
EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_SPEC_CANYON = 2

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_GAS_REM = 48
EVM_F_CODE_PTR = 72
EVM_F_CODE_LEN = 80
EVM_F_JUMPDEST = 88
EVM_F_PC = 96
EVM_F_CD_PTR = 104
EVM_F_CD_LEN = 112
EVM_F_SPEC_ID = 184

EVM_GAS_JUMPDEST = 1
EVM_GAS_BASE = 2
EVM_GAS_VERYLOW = 3
EVM_GAS_MID = 8
EVM_GAS_HIGH = 10


def _disjoint(a, asz, b, bsz) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + asz, b), z3.ULE(b + bsz, a))


def _u256_load(mem, base: z3.BitVecRef, conds: list) -> z3.BitVecRef:
    w0 = mem.load(base + bv64(0), 8, extra_conds=conds)
    w1 = mem.load(base + bv64(8), 8, extra_conds=conds)
    w2 = mem.load(base + bv64(16), 8, extra_conds=conds)
    w3 = mem.load(base + bv64(24), 8, extra_conds=conds)
    return z3.Concat(w3, w2, w1, w0)


def _be64(val64: z3.BitVecRef) -> z3.BitVecRef:
    bs = [z3.Extract(8 * (i + 1) - 1, 8 * i, val64) for i in range(8)]
    return z3.Concat(*bs)


def _u256_load_be(mem, base: z3.BitVecRef, conds: list) -> z3.BitVecRef:
    w3 = _be64(mem.load(base + bv64(0), 8, extra_conds=conds))
    w2 = _be64(mem.load(base + bv64(8), 8, extra_conds=conds))
    w1 = _be64(mem.load(base + bv64(16), 8, extra_conds=conds))
    w0 = _be64(mem.load(base + bv64(24), 8, extra_conds=conds))
    return z3.Concat(w3, w2, w1, w0)


# --- 1. mako_evm_fast_push_op ---

def _setup_fast_push(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fp_stack_ptr", 64)
    slen = z3.BitVec("fp_stack_len", 64)
    gas = z3.BitVec("fp_gas_rem", 64)
    pc = z3.BitVec("fp_pc", 64)
    cp = z3.BitVec("fp_code_ptr", 64)
    cl = z3.BitVec("fp_code_len", 64)
    spec_id = z3.BitVec("fp_spec_id", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "code_ptr": cp, "code_len": cl, "spec_id": spec_id,
    })
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_CODE_PTR), cp, 8)
        .store(f + bv64(EVM_F_CODE_LEN), cl, 8)
        .store(f + bv64(EVM_F_SPEC_ID), spec_id, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("code", cp, cl, writable=False))


def _pre_fast_push(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    cp = st.sym_addrs["code_ptr"]
    cl = st.sym_addrs["code_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(cl, bv64(1 << 40)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        z3.ULE(cp, cp + cl),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), cp, cl),
        _disjoint(sp, bv64(EVM_STACK_BYTES), cp, cl),
    )


def _post_fast_push(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    cp = e.sym_addrs["code_ptr"]
    cl = e.sym_addrs["code_len"]
    spec_id = e.sym_addrs["spec_id"]
    slot = sp + (slen << 5)
    rc = r.path_conds

    is_p0 = z3.And(
        op == bv64(0x5F),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        z3.UGE(spec_id, bv64(EVM_SPEC_CANYON)),
        z3.UGE(gas, bv64(EVM_GAS_BASE)),
    )
    n = op - bv64(0x5F)
    is_p1 = z3.And(
        op == bv64(0x60),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.LShR(cl, 24) == bv64(0),
        z3.ULT(pc, cl),
        z3.UGE(cl - pc, bv64(2)),
    )
    is_p2_8 = z3.And(
        z3.UGE(op, bv64(0x61)),
        z3.ULE(op, bv64(0x67)),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.LShR(cl, 24) == bv64(0),
        z3.ULT(pc, cl),
        z3.UGE(cl - pc, bv64(9)),
    )

    p1_val = z3.ZeroExt(248, e.mem.load(cp + pc + bv64(1), 1, extra_conds=[is_p1]))
    raw8 = e.mem.load(cp + pc + bv64(1), 8, extra_conds=[is_p2_8])
    sh = bv64(64) - (n << 3)
    p2_8_val = z3.ZeroExt(192, z3.LShR(_be64(raw8), sh))

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    p0_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_p0]) == z3.BitVecVal(0, 256),
        r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
    )
    p1_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_p1]) == p1_val,
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(2),
    )
    p2_8_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_p2_8]) == p2_8_val,
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen + bv64(1),
        r_pc == pc + n + bv64(1),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_p0, p0_post, z3.If(is_p1, p1_post, z3.If(is_p2_8, p2_8_post, miss_post)))


register_spec(ProofSpec(
    name="mako_evm_fast_push_op",
    setup=_setup_fast_push,
    precond=_pre_fast_push,
    postcond=_post_fast_push,
))


# --- 2. mako_evm_fast_stack_op / alu / unary shared setup ---

def _setup_fast_stack(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fs_stack_ptr", 64)
    slen = z3.BitVec("fs_stack_len", 64)
    gas = z3.BitVec("fs_gas_rem", 64)
    pc = z3.BitVec("fs_pc", 64)
    st.sym_addrs.update({"stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc})
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _pre_fast_stack(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
    )


def _post_fast_stack(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_jd = z3.And(op == bv64(0x5B), z3.UGE(gas, bv64(EVM_GAS_JUMPDEST)))
    is_pop = z3.And(
        op == bv64(0x50), z3.UGE(gas, bv64(EVM_GAS_BASE)),
        z3.UGE(slen, bv64(1)), z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    dup_n = op - bv64(0x7F)
    is_dup = z3.And(
        z3.UGE(op, bv64(0x80)), z3.ULE(op, bv64(0x8F)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, dup_n), z3.ULT(slen, bv64(EVM_STACK_MAX)),
    )
    swap_n = op - bv64(0x8F)
    is_swap = z3.And(
        z3.UGE(op, bv64(0x90)), z3.ULE(op, bv64(0x9F)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGT(slen, swap_n), z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )

    jd_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_JUMPDEST),
        r_slen == slen, r_pc == pc + bv64(1),
    )
    pop_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen - bv64(1), r_pc == pc + bv64(1),
    )
    dup_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen + bv64(1), r_pc == pc + bv64(1),
        _u256_load(r.mem, sp + (slen << 5), [is_dup])
        == _u256_load(e.mem, sp + ((slen - dup_n) << 5), [is_dup]),
    )
    top_a = sp + ((slen - bv64(1)) << 5)
    oth_a = sp + ((slen - bv64(1) - swap_n) << 5)
    swap_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen, r_pc == pc + bv64(1),
        _u256_load(r.mem, top_a, [is_swap]) == _u256_load(e.mem, oth_a, [is_swap]),
        _u256_load(r.mem, oth_a, [is_swap]) == _u256_load(e.mem, top_a, [is_swap]),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(
        is_jd, jd_post,
        z3.If(is_pop, pop_post, z3.If(is_dup, dup_post, z3.If(is_swap, swap_post, miss_post))),
    )


register_spec(ProofSpec(
    name="mako_evm_fast_stack_op",
    setup=_setup_fast_stack,
    precond=_pre_fast_stack,
    postcond=_post_fast_stack,
))


# --- 3. mako_evm_fast_alu_op ---

def _post_fast_alu(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_bin_op = z3.Or(
        op == bv64(0x01), op == bv64(0x03), op == bv64(0x14),
        op == bv64(0x16), op == bv64(0x17), op == bv64(0x18),
    )
    is_bin = z3.And(
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        is_bin_op,
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    a = _u256_load(e.mem, top_addr, [is_bin])
    b = _u256_load(e.mem, sec_addr, [is_bin])
    z0 = z3.BitVecVal(0, 256)
    z1 = z3.BitVecVal(1, 256)
    b_res = z3.If(
        op == bv64(0x01), a + b,
        z3.If(
            op == bv64(0x03), a - b,
            z3.If(
                op == bv64(0x14), z3.If(a == b, z1, z0),
                z3.If(
                    op == bv64(0x16), a & b,
                    z3.If(op == bv64(0x17), a | b, a ^ b),
                ),
            ),
        ),
    )
    b_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(1), r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_bin]) == b_res,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_bin, b_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_alu_op",
    setup=_setup_fast_stack,
    precond=_pre_fast_stack,
    postcond=_post_fast_alu,
))


# --- 4. mako_evm_fast_unary_op ---

def _post_fast_unary(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_u = z3.And(
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(1)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        z3.Or(op == bv64(0x15), op == bv64(0x19)),
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    a = _u256_load(e.mem, top_addr, [is_u])
    z0 = z3.BitVecVal(0, 256)
    z1 = z3.BitVecVal(1, 256)
    u_res = z3.If(op == bv64(0x19), ~a, z3.If(a == z0, z1, z0))
    u_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen, r_pc == pc + bv64(1),
        _u256_load(r.mem, top_addr, [is_u]) == u_res,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_u, u_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_unary_op",
    setup=_setup_fast_stack,
    precond=_pre_fast_stack,
    postcond=_post_fast_unary,
))


# --- 5. mako_evm_fast_jump_op ---

def _setup_fast_jump(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fj_stack_ptr", 64)
    slen = z3.BitVec("fj_stack_len", 64)
    gas = z3.BitVec("fj_gas_rem", 64)
    pc = z3.BitVec("fj_pc", 64)
    jd = z3.BitVec("fj_jd_ptr", 64)
    cl = z3.BitVec("fj_code_len", 64)
    jl = z3.LShR(cl + bv64(7), 3)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "jd_ptr": jd, "code_len": cl, "jd_len": jl,
    })
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_CODE_LEN), cl, 8)
        .store(f + bv64(EVM_F_JUMPDEST), jd, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("jumpdest", jd, jl, writable=False))


def _pre_fast_jump(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    jd = st.sym_addrs["jd_ptr"]
    cl = st.sym_addrs["code_len"]
    jl = st.sym_addrs["jd_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(cl, bv64(1 << 40)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        z3.ULE(jd, jd + jl),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), jd, jl),
        _disjoint(sp, bv64(EVM_STACK_BYTES), jd, jl),
    )


def _post_fast_jump(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    jd = e.sym_addrs["jd_ptr"]
    cl = e.sym_addrs["code_len"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    has1 = z3.And(z3.UGE(slen, bv64(1)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    has2 = z3.And(z3.UGE(slen, bv64(2)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    d0 = e.mem.load(top_addr + bv64(0), 8, extra_conds=[has1])
    d1 = e.mem.load(top_addr + bv64(8), 8, extra_conds=[has1])
    d2 = e.mem.load(top_addr + bv64(16), 8, extra_conds=[has1])
    d3 = e.mem.load(top_addr + bv64(24), 8, extra_conds=[has1])
    cond256 = _u256_load(e.mem, sec_addr, [has2])
    dest64 = d0
    dest_hi_zero = (d1 | d2 | d3) == bv64(0)
    dest_in = z3.And(dest_hi_zero, z3.LShR(cl, 24) == bv64(0), z3.ULT(dest64, cl), jd != bv64(0))
    bm_byte = e.mem.load(jd + z3.LShR(dest64, 3), 1, extra_conds=[has1, dest_in])
    bm_bit = z3.LShR(z3.ZeroExt(56, bm_byte), dest64 & bv64(7)) & bv64(1)
    dest_valid = z3.And(dest_in, bm_bit == bv64(1))

    is_jmp = z3.And(op == bv64(0x56), z3.UGE(gas, bv64(EVM_GAS_MID)), has1, dest_valid)
    is_jmpi_base = z3.And(op == bv64(0x57), z3.UGE(gas, bv64(EVM_GAS_HIGH)), has2)
    is_jmpi_fall = z3.And(is_jmpi_base, cond256 == z3.BitVecVal(0, 256))
    is_jmpi_take = z3.And(is_jmpi_base, cond256 != z3.BitVecVal(0, 256), dest_valid)

    jmp_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_MID),
        r_slen == slen - bv64(1), r_pc == dest64,
    )
    jmpi_fall_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_HIGH),
        r_slen == slen - bv64(2), r_pc == pc + bv64(1),
    )
    jmpi_take_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_HIGH),
        r_slen == slen - bv64(2), r_pc == dest64,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(
        is_jmp, jmp_post,
        z3.If(is_jmpi_fall, jmpi_fall_post, z3.If(is_jmpi_take, jmpi_take_post, miss_post)),
    )


register_spec(ProofSpec(
    name="mako_evm_fast_jump_op",
    setup=_setup_fast_jump,
    precond=_pre_fast_jump,
    postcond=_post_fast_jump,
))


# --- 6. mako_evm_fast_push9_16_op ---

def _setup_fast_push9_16(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fp16_stack_ptr", 64)
    slen = z3.BitVec("fp16_stack_len", 64)
    gas = z3.BitVec("fp16_gas_rem", 64)
    pc = z3.BitVec("fp16_pc", 64)
    cp = z3.BitVec("fp16_code_ptr", 64)
    cl = z3.BitVec("fp16_code_len", 64)
    raw_hi = z3.BitVec("fp16_raw_hi", 64)
    raw_lo = z3.BitVec("fp16_raw_lo", 64)
    base = cp + (pc + bv64(1))
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "code_ptr": cp, "code_len": cl, "raw_hi": raw_hi, "raw_lo": raw_lo,
    })
    st.mem = (
        st.mem.store(base, raw_hi, 8)
        .store(base + bv64(8), raw_lo, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_CODE_PTR), cp, 8)
        .store(f + bv64(EVM_F_CODE_LEN), cl, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("code", cp, cl, writable=False))


def _post_fast_push9_16(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    cl = e.sym_addrs["code_len"]
    raw_hi = e.sym_addrs["raw_hi"]
    raw_lo = e.sym_addrs["raw_lo"]
    slot = sp + (slen << 5)
    rc = r.path_conds

    is_p16 = z3.And(
        z3.UGE(op, bv64(0x68)),
        z3.ULE(op, bv64(0x6F)),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.LShR(cl, 24) == bv64(0),
        z3.ULT(pc, cl),
        z3.UGE(cl - pc, bv64(17)),
    )
    n = op - bv64(0x5F)
    raw128 = z3.Concat(_be64(raw_hi), _be64(raw_lo))
    sh = bv64(128) - (n << 3)
    p16_val = z3.ZeroExt(128, z3.LShR(raw128, z3.ZeroExt(64, sh)))

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    p16_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_p16]) == p16_val,
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen + bv64(1),
        r_pc == pc + n + bv64(1),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_p16, p16_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_push9_16_op",
    setup=_setup_fast_push9_16,
    precond=_pre_fast_push,
    postcond=_post_fast_push9_16,
))


# --- 7. mako_evm_fast_cmp_op (LT, GT, SLT, SGT) ---

def _post_fast_cmp(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_cmp = z3.And(
        z3.UGE(op, bv64(0x10)),
        z3.ULE(op, bv64(0x13)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    a = _u256_load(e.mem, top_addr, [is_cmp])
    b = _u256_load(e.mem, sec_addr, [is_cmp])
    z0 = z3.BitVecVal(0, 256)
    z1 = z3.BitVecVal(1, 256)
    c_res = z3.If(
        op == bv64(0x10), z3.If(z3.ULT(a, b), z1, z0),
        z3.If(
            op == bv64(0x11), z3.If(z3.UGT(a, b), z1, z0),
            z3.If(op == bv64(0x12), z3.If(a < b, z1, z0), z3.If(a > b, z1, z0)),
        ),
    )
    c_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(1), r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_cmp]) == c_res,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_cmp, c_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_cmp_op",
    setup=_setup_fast_stack,
    precond=_pre_fast_stack,
    postcond=_post_fast_cmp,
))


# --- 8. mako_evm_fast_byte_op (BYTE 0x1A) ---

def _pre_fast_stack_nowrap(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
    )


def _setup_fast_byte(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fb_stack_ptr", 64)
    slen = z3.BitVec("fb_stack_len", 64)
    gas = z3.BitVec("fb_gas_rem", 64)
    pc = z3.BitVec("fb_pc", 64)
    i0 = z3.BitVec("fb_i0", 64)
    i1 = z3.BitVec("fb_i1", 64)
    i2 = z3.BitVec("fb_i2", 64)
    i3 = z3.BitVec("fb_i3", 64)
    top_addr = sp + ((slen - bv64(1)) << 5)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "i0": i0, "i1": i1, "i2": i2, "i3": i3,
    })
    st.mem = (
        st.mem.store(top_addr, i0, 8)
        .store(top_addr + bv64(8), i1, 8)
        .store(top_addr + bv64(16), i2, 8)
        .store(top_addr + bv64(24), i3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _post_fast_byte(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    i0, i1, i2, i3 = e.sym_addrs["i0"], e.sym_addrs["i1"], e.sym_addrs["i2"], e.sym_addrs["i3"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_byte = z3.And(
        op == bv64(0x1A),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    val = _u256_load(e.mem, sec_addr, [is_byte])
    idx_in = z3.And((i1 | i2 | i3) == bv64(0), z3.ULT(i0, bv64(32)))
    sh_bits = z3.ZeroExt(192, (bv64(31) - i0) << bv64(3))
    extracted = z3.Extract(63, 0, z3.LShR(val, sh_bits)) & bv64(0xFF)
    b_res = z3.ZeroExt(192, z3.If(idx_in, extracted, bv64(0)))
    b_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(1), r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_byte]) == b_res,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_byte, b_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_byte_op",
    setup=_setup_fast_byte,
    precond=_pre_fast_stack_nowrap,
    postcond=_post_fast_byte,
))


# --- 9 & 10. mako_evm_fast_shl_op / mako_evm_fast_shr_op ---

def _setup_fast_shift(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fsh_stack_ptr", 64)
    slen = z3.BitVec("fsh_stack_len", 64)
    gas = z3.BitVec("fsh_gas_rem", 64)
    pc = z3.BitVec("fsh_pc", 64)
    s0, s1, s2, s3 = [z3.BitVec(f"fsh_s{k}", 64) for k in range(4)]
    v0, v1, v2, v3 = [z3.BitVec(f"fsh_v{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "s0": s0, "s1": s1, "s2": s2, "s3": s3,
        "v0": v0, "v1": v1, "v2": v2, "v3": v3,
    })
    st.mem = (
        st.mem.store(sec_addr, v0, 8)
        .store(sec_addr + bv64(8), v1, 8)
        .store(sec_addr + bv64(16), v2, 8)
        .store(sec_addr + bv64(24), v3, 8)
        .store(top_addr, s0, 8)
        .store(top_addr + bv64(8), s1, 8)
        .store(top_addr + bv64(16), s2, 8)
        .store(top_addr + bv64(24), s3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _make_post_fast_shift(expected_op: int, is_shl: bool):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        f = e.regs[0]
        op = e.regs[1]
        sp = e.sym_addrs["stack_ptr"]
        slen = e.sym_addrs["stack_len"]
        gas = e.sym_addrs["gas_rem"]
        pc = e.sym_addrs["pc"]
        s0, s1 = e.sym_addrs["s0"], e.sym_addrs["s1"]
        s2, s3 = e.sym_addrs["s2"], e.sym_addrs["s3"]
        v = z3.Concat(e.sym_addrs["v3"], e.sym_addrs["v2"], e.sym_addrs["v1"], e.sym_addrs["v0"])
        rc = r.path_conds

        r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
        r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
        r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

        is_sh = z3.And(
            op == bv64(expected_op),
            z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
            z3.UGE(slen, bv64(2)),
            z3.ULE(slen, bv64(EVM_STACK_MAX)),
        )
        top_addr = sp + ((slen - bv64(1)) << 5)
        sec_addr = top_addr - bv64(32)
        z0 = z3.BitVecVal(0, 256)
        s_in = z3.And((s1 | s2 | s3) == bv64(0), z3.ULT(s0, bv64(256)))
        sh256 = z3.ZeroExt(192, s0)
        shifted = (v << sh256) if is_shl else z3.LShR(v, sh256)
        s_res = z3.If(s_in, shifted, z0)
        s_post = z3.And(
            r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
            r_slen == slen - bv64(1), r_pc == pc + bv64(1),
            _u256_load(r.mem, sec_addr, [is_sh]) == s_res,
        )
        miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
        return z3.If(is_sh, s_post, miss_post)
    return _post


register_spec(ProofSpec(
    name="mako_evm_fast_shl_op",
    setup=_setup_fast_shift,
    precond=_pre_fast_stack_nowrap,
    postcond=_make_post_fast_shift(0x1B, True),
))

register_spec(ProofSpec(
    name="mako_evm_fast_shr_op",
    setup=_setup_fast_shift,
    precond=_pre_fast_stack_nowrap,
    postcond=_make_post_fast_shift(0x1C, False),
))


# --- 11. mako_evm_fast_mem_op (MLOAD 0x51 / MSTORE 0x52 in-bounds) ---

def _setup_fast_mem(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fm_stack_ptr", 64)
    slen = z3.BitVec("fm_stack_len", 64)
    mptr = z3.BitVec("fm_mem_ptr", 64)
    mlen = z3.BitVec("fm_mem_len", 64)
    gas = z3.BitVec("fm_gas_rem", 64)
    pc = z3.BitVec("fm_pc", 64)
    o0, o1, o2, o3 = [z3.BitVec(f"fm_o{k}", 64) for k in range(4)]
    m0, m1, m2, m3 = [z3.BitVec(f"fm_m{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    maddr = mptr + o0
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "mem_ptr": mptr, "mem_len": mlen,
        "gas_rem": gas, "pc": pc, "o0": o0, "o1": o1, "o2": o2, "o3": o3,
        "m0": m0, "m1": m1, "m2": m2, "m3": m3,
    })
    st.mem = (
        st.mem.store(maddr, m0, 8)
        .store(maddr + bv64(8), m1, 8)
        .store(maddr + bv64(16), m2, 8)
        .store(maddr + bv64(24), m3, 8)
        .store(top_addr, o0, 8)
        .store(top_addr + bv64(8), o1, 8)
        .store(top_addr + bv64(16), o2, 8)
        .store(top_addr + bv64(24), o3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_PTR), mptr, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("mem", mptr, mlen, writable=True))


def _pre_fast_mem(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    mptr = st.sym_addrs["mem_ptr"]
    mlen = st.sym_addrs["mem_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(mlen, bv64(1 << 40)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        z3.ULE(mptr, mptr + mlen),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), mptr, mlen),
        _disjoint(sp, bv64(EVM_STACK_BYTES), mptr, mlen),
    )


def _post_fast_mem(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    mptr = e.sym_addrs["mem_ptr"]
    mlen = e.sym_addrs["mem_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    o0, o1 = e.sym_addrs["o0"], e.sym_addrs["o1"]
    o2, o3 = e.sym_addrs["o2"], e.sym_addrs["o3"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    has1 = z3.And(z3.UGE(slen, bv64(1)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    has2 = z3.And(z3.UGE(slen, bv64(2)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    top_addr = sp + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    in_bounds = z3.And(
        mptr != bv64(0),
        z3.LShR(mlen, 24) == bv64(0),
        z3.LShR(o0, 24) == bv64(0),
        z3.UGE(mlen, bv64(32)),
        (o1 | o2 | o3) == bv64(0),
        z3.ULE(o0, mlen - bv64(32)),
    )
    is_mload = z3.And(op == bv64(0x51), z3.UGE(gas, bv64(EVM_GAS_VERYLOW)), has1, in_bounds)
    is_mstore = z3.And(op == bv64(0x52), z3.UGE(gas, bv64(EVM_GAS_VERYLOW)), has2, in_bounds)
    maddr = mptr + o0
    m_e3 = _be64(e.sym_addrs["m0"])
    m_e2 = _be64(e.sym_addrs["m1"])
    m_e1 = _be64(e.sym_addrs["m2"])
    m_e0 = _be64(e.sym_addrs["m3"])
    mload_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen, r_pc == pc + bv64(1),
        r.mem.load(top_addr, 8, extra_conds=[is_mload]) == m_e0,
        r.mem.load(top_addr + bv64(8), 8, extra_conds=[is_mload]) == m_e1,
        r.mem.load(top_addr + bv64(16), 8, extra_conds=[is_mload]) == m_e2,
        r.mem.load(top_addr + bv64(24), 8, extra_conds=[is_mload]) == m_e3,
    )
    v0 = e.mem.load(sec_addr, 8, extra_conds=[is_mstore])
    v1 = e.mem.load(sec_addr + bv64(8), 8, extra_conds=[is_mstore])
    v2 = e.mem.load(sec_addr + bv64(16), 8, extra_conds=[is_mstore])
    v3 = e.mem.load(sec_addr + bv64(24), 8, extra_conds=[is_mstore])
    mstore_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(2), r_pc == pc + bv64(1),
        r.mem.load(maddr, 8, extra_conds=[is_mstore]) == _be64(v3),
        r.mem.load(maddr + bv64(8), 8, extra_conds=[is_mstore]) == _be64(v2),
        r.mem.load(maddr + bv64(16), 8, extra_conds=[is_mstore]) == _be64(v1),
        r.mem.load(maddr + bv64(24), 8, extra_conds=[is_mstore]) == _be64(v0),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_mload, mload_post, z3.If(is_mstore, mstore_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_mem_op",
    setup=_setup_fast_mem,
    precond=_pre_fast_mem,
    postcond=_post_fast_mem,
))


# --- 12. mako_evm_fast_calldataload_op (CALLDATALOAD 0x35) ---

def _setup_fast_cdl(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fcd_stack_ptr", 64)
    slen = z3.BitVec("fcd_stack_len", 64)
    cd_ptr = z3.BitVec("fcd_cd_ptr", 64)
    cd_len = z3.BitVec("fcd_cd_len", 64)
    gas = z3.BitVec("fcd_gas_rem", 64)
    pc = z3.BitVec("fcd_pc", 64)
    o0, o1, o2, o3 = [z3.BitVec(f"fcd_o{k}", 64) for k in range(4)]
    c0, c1, c2, c3 = [z3.BitVec(f"fcd_c{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    cd_addr = cd_ptr + o0
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "cd_ptr": cd_ptr, "cd_len": cd_len,
        "gas_rem": gas, "pc": pc, "o0": o0, "o1": o1, "o2": o2, "o3": o3,
        "c0": c0, "c1": c1, "c2": c2, "c3": c3,
    })
    st.mem = (
        st.mem.store(cd_addr, c0, 8)
        .store(cd_addr + bv64(8), c1, 8)
        .store(cd_addr + bv64(16), c2, 8)
        .store(cd_addr + bv64(24), c3, 8)
        .store(top_addr, o0, 8)
        .store(top_addr + bv64(8), o1, 8)
        .store(top_addr + bv64(16), o2, 8)
        .store(top_addr + bv64(24), o3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_CD_PTR), cd_ptr, 8)
        .store(f + bv64(EVM_F_CD_LEN), cd_len, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("cd", cd_ptr, cd_len, writable=False))


def _pre_fast_cdl(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    cd_ptr = st.sym_addrs["cd_ptr"]
    cd_len = st.sym_addrs["cd_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(cd_len, bv64(1 << 40)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        z3.ULE(cd_ptr, cd_ptr + cd_len),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), cd_ptr, cd_len),
        _disjoint(sp, bv64(EVM_STACK_BYTES), cd_ptr, cd_len),
    )


def _post_fast_cdl(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    cd_ptr = e.sym_addrs["cd_ptr"]
    cd_len = e.sym_addrs["cd_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    o0, o1 = e.sym_addrs["o0"], e.sym_addrs["o1"]
    o2, o3 = e.sym_addrs["o2"], e.sym_addrs["o3"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    base_ok = z3.And(
        op == bv64(0x35),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(1)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    o_hi = o1 | o2 | o3
    is_zero = z3.And(base_ok, z3.Or(o_hi != bv64(0), z3.UGE(o0, cd_len)))
    is_full = z3.And(
        base_ok,
        o_hi == bv64(0),
        z3.ULT(o0, cd_len),
        z3.LShR(cd_len, 24) == bv64(0),
        z3.LShR(o0, 24) == bv64(0),
        z3.UGE(cd_len, bv64(32)),
        z3.ULE(o0, cd_len - bv64(32)),
        cd_ptr != bv64(0),
    )
    c_e3 = _be64(e.sym_addrs["c0"])
    c_e2 = _be64(e.sym_addrs["c1"])
    c_e1 = _be64(e.sym_addrs["c2"])
    c_e0 = _be64(e.sym_addrs["c3"])
    is_hit = z3.Or(is_zero, is_full)
    r_w0 = r.mem.load(top_addr, 8, extra_conds=[is_hit])
    r_w1 = r.mem.load(top_addr + bv64(8), 8, extra_conds=[is_hit])
    r_w2 = r.mem.load(top_addr + bv64(16), 8, extra_conds=[is_hit])
    r_w3 = r.mem.load(top_addr + bv64(24), 8, extra_conds=[is_hit])
    zero_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen, r_pc == pc + bv64(1),
        r_w0 == bv64(0), r_w1 == bv64(0), r_w2 == bv64(0), r_w3 == bv64(0),
    )
    full_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen, r_pc == pc + bv64(1),
        r_w0 == c_e0, r_w1 == c_e1, r_w2 == c_e2, r_w3 == c_e3,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_full, full_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_calldataload_op",
    setup=_setup_fast_cdl,
    precond=_pre_fast_cdl,
    postcond=_post_fast_cdl,
))


# --- 13 & 14. mako_evm_fast_lo / mako_evm_fast_hi dispatchers ---

_FAST_DISPATCH_TARGETS = {
    "mako_evm_fast_push_op",
    "mako_evm_fast_push9_16_op",
    "mako_evm_fast_stack_op",
    "mako_evm_fast_alu_op",
    "mako_evm_fast_unary_op",
    "mako_evm_fast_cmp_op",
    "mako_evm_fast_byte_op",
    "mako_evm_fast_shl_op",
    "mako_evm_fast_shr_op",
    "mako_evm_fast_mem_op",
    "mako_evm_fast_jump_op",
    "mako_evm_fast_calldataload_op",
    "mako_evm_fast_mul_op",
    "mako_evm_fast_sar_op",
    "mako_evm_fast_mstore8_op",
    "mako_evm_fast_push17_32_op",
    "mako_evm_fast_info_lo_op",
    "mako_evm_fast_info_hi_op",
    "mako_evm_fast_divmod_op",
    "mako_evm_fast_clz_op",
    "mako_evm_fast_env",
    "mako_evm_fast_mcopy_op",
    "mako_evm_fast_arith_hi",
    "mako_evm_fast_keccak_op",
}


def _fast_disp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in _FAST_DISPATCH_TARGETS:
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fd_0x{st.pc:x}")
        clobber_caller_saved(st, f"fd_{st.steps}")
        hit = z3.BitVec(f"fd_h_{st.steps}", 64)
        st.path_conds.append(z3.Or(hit == bv64(0), hit == bv64(1)))
        st.regs[0] = hit
        return
    raise AssertionError(f"unexpected call target {target}")


for _disp_name in ("mako_evm_fast_lo", "mako_evm_fast_hi"):
    register_spec(ProofSpec(
        name=_disp_name,
        setup=lambda st: st.regions.append(
            MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True)
        ),
        call_handler=_fast_disp_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    ))
