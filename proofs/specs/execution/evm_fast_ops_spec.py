"""100% formal machine-code proofs for src/execution/evm/fast_ops.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64
from spec_api import ProofSpec, register_spec

EVM_FRAME_SIZE = 304
EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_SPEC_CANYON = 2

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_GAS_REM = 48
EVM_F_CODE_PTR = 72
EVM_F_CODE_LEN = 80
EVM_F_JUMPDEST = 88
EVM_F_PC = 96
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
        z3.ULT(pc, cl),
        z3.UGE(cl - pc, bv64(2)),
    )
    is_p2_8 = z3.And(
        z3.UGE(op, bv64(0x61)),
        z3.ULE(op, bv64(0x67)),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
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
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        _disjoint(
            st.regs[0], bv64(EVM_FRAME_SIZE),
            st.sym_addrs["stack_ptr"], bv64(EVM_STACK_BYTES),
        ),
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
    dest_in = z3.And(dest_hi_zero, z3.ULT(dest64, cl), jd != bv64(0))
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
