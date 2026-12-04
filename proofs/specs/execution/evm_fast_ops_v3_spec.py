"""100% formal machine-code proofs for src/execution/evm/fast_ops_v3.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64
from spec_api import ProofSpec, register_spec

EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_FRAME_SIZE = 304

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_GAS_REM = 48
EVM_F_CODE_PTR = 72
EVM_F_CODE_LEN = 80
EVM_F_PC = 96
EVM_F_CD_LEN = 112
EVM_F_RD_LEN = 128

EVM_GAS_BASE = 2
EVM_GAS_VERYLOW = 3
EVM_GAS_LOW = 5


def _disjoint(p1, sz1, p2, sz2):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _be64(w: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, w) for i in range(8)])


def _u256_load(mem, addr: z3.BitVecRef, extra_conds) -> z3.BitVecRef:
    w0 = mem.load(addr, 8, extra_conds=extra_conds)
    w1 = mem.load(addr + bv64(8), 8, extra_conds=extra_conds)
    w2 = mem.load(addr + bv64(16), 8, extra_conds=extra_conds)
    w3 = mem.load(addr + bv64(24), 8, extra_conds=extra_conds)
    return z3.Concat(w3, w2, w1, w0)


def _pre_fast_stack(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
    )


# --- 1. mako_evm_fast_mul_op (MUL 0x02, 64x64->128 fast path) ---

def _setup_fast_mul(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fmul_stack_ptr", 64)
    slen = z3.BitVec("fmul_stack_len", 64)
    gas = z3.BitVec("fmul_gas_rem", 64)
    pc = z3.BitVec("fmul_pc", 64)
    a0, a1, a2, a3 = [z3.BitVec(f"fmul_a{k}", 64) for k in range(4)]
    b0, b1, b2, b3 = [z3.BitVec(f"fmul_b{k}", 64) for k in range(4)]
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


def _post_fast_mul(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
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

    hi_zero = (a1 | a2 | a3 | b1 | b2 | b3) == bv64(0)
    is_hit = z3.And(
        op == bv64(0x02),
        z3.UGE(gas, bv64(EVM_GAS_LOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        hi_zero,
    )
    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    prod128 = z3.ZeroExt(64, a0) * z3.ZeroExt(64, b0)
    exp_u256 = z3.ZeroExt(128, prod128)
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_LOW),
        r_slen == slen - bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_hit]) == exp_u256,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_mul_op",
    setup=_setup_fast_mul,
    precond=_pre_fast_stack,
    postcond=_post_fast_mul,
))


# --- 2. mako_evm_fast_sar_op (SAR 0x1D) ---

def _setup_fast_sar(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fsar_stack_ptr", 64)
    slen = z3.BitVec("fsar_stack_len", 64)
    gas = z3.BitVec("fsar_gas_rem", 64)
    pc = z3.BitVec("fsar_pc", 64)
    s0, s1, s2, s3 = [z3.BitVec(f"fsar_s{k}", 64) for k in range(4)]
    v0, v1, v2, v3 = [z3.BitVec(f"fsar_v{k}", 64) for k in range(4)]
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


def _post_fast_sar(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    s0, s1, s2, s3 = [e.sym_addrs[f"s{k}"] for k in range(4)]
    v = z3.Concat(e.sym_addrs["v3"], e.sym_addrs["v2"], e.sym_addrs["v1"], e.sym_addrs["v0"])
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_hit = z3.And(
        op == bv64(0x1D),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    ovf = z3.Or((s1 | s2 | s3) != bv64(0), z3.UGE(s0, bv64(256)))
    sign_fill = v >> z3.BitVecVal(255, 256)
    exp = z3.If(ovf, sign_fill, v >> z3.ZeroExt(192, s0))
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, sec_addr, [is_hit]) == exp,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_sar_op",
    setup=_setup_fast_sar,
    precond=_pre_fast_stack,
    postcond=_post_fast_sar,
))


# --- 3. mako_evm_fast_mstore8_op (MSTORE8 0x53 in-bounds) ---

def _setup_fast_mstore8(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fm8_stack_ptr", 64)
    slen = z3.BitVec("fm8_stack_len", 64)
    mptr = z3.BitVec("fm8_mem_ptr", 64)
    mlen = z3.BitVec("fm8_mem_len", 64)
    gas = z3.BitVec("fm8_gas_rem", 64)
    pc = z3.BitVec("fm8_pc", 64)
    o0, o1, o2, o3 = [z3.BitVec(f"fm8_o{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "mem_ptr": mptr, "mem_len": mlen,
        "gas_rem": gas, "pc": pc, "o0": o0, "o1": o1, "o2": o2, "o3": o3,
    })
    st.mem = (
        st.mem.store(top_addr, o0, 8)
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


def _pre_fast_mstore8(st: SymState) -> z3.BoolRef:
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


def _post_fast_mstore8(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    mptr = e.sym_addrs["mem_ptr"]
    mlen = e.sym_addrs["mem_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    o0, o1, o2, o3 = [e.sym_addrs[f"o{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_hit = z3.And(
        op == bv64(0x53),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        mptr != bv64(0),
        z3.LShR(mlen, 24) == bv64(0),
        (o1 | o2 | o3) == bv64(0),
        z3.LShR(o0, 24) == bv64(0),
        z3.ULT(o0, mlen),
    )
    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    val_b = e.mem.load(sec_addr, 1, extra_conds=[is_hit])
    written_b = r.mem.load(mptr + o0, 1, extra_conds=[is_hit])
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(2),
        r_pc == pc + bv64(1),
        written_b == val_b,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_mstore8_op",
    setup=_setup_fast_mstore8,
    precond=_pre_fast_mstore8,
    postcond=_post_fast_mstore8,
))


# --- 4. mako_evm_fast_push17_32_op (PUSH17..PUSH32 = 0x70..0x7F) ---

def _setup_fast_push17_32(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fp32_stack_ptr", 64)
    slen = z3.BitVec("fp32_stack_len", 64)
    gas = z3.BitVec("fp32_gas_rem", 64)
    pc = z3.BitVec("fp32_pc", 64)
    cp = z3.BitVec("fp32_code_ptr", 64)
    cl = z3.BitVec("fp32_code_len", 64)
    r0, r1, r2, r3 = [z3.BitVec(f"fp32_r{k}", 64) for k in range(4)]
    base = cp + (pc + bv64(1))
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "code_ptr": cp, "code_len": cl,
        "r0": r0, "r1": r1, "r2": r2, "r3": r3,
    })
    st.mem = (
        st.mem.store(base, r0, 8)
        .store(base + bv64(8), r1, 8)
        .store(base + bv64(16), r2, 8)
        .store(base + bv64(24), r3, 8)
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


def _pre_fast_push17_32(st: SymState) -> z3.BoolRef:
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


def _post_fast_push17_32(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    cp = e.sym_addrs["code_ptr"]
    cl = e.sym_addrs["code_len"]
    r0, r1, r2, r3 = [e.sym_addrs[f"r{k}"] for k in range(4)]
    slot = sp + (slen << 5)
    rc = r.path_conds

    is_hit = z3.And(
        z3.UGE(op, bv64(0x70)),
        z3.ULE(op, bv64(0x7F)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.ULT(slen, bv64(EVM_STACK_MAX)),
        cp != bv64(0),
        z3.LShR(cl, 24) == bv64(0),
        z3.ULT(pc, cl),
        z3.UGE(cl - pc, bv64(33)),
    )
    n = op - bv64(0x5F)
    raw256 = z3.Concat(_be64(r0), _be64(r1), _be64(r2), _be64(r3))
    sh = (bv64(0x7F) - op) << bv64(3)
    exp_val = z3.LShR(raw256, z3.ZeroExt(192, sh))

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    hit_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_hit]) == exp_val,
        r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen + bv64(1),
        r_pc == pc + n + bv64(1),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_push17_32_op",
    setup=_setup_fast_push17_32,
    precond=_pre_fast_push17_32,
    postcond=_post_fast_push17_32,
))


# --- 5. mako_evm_fast_info_lo_op (CALLDATASIZE/CODESIZE/RETURNDATASIZE) ---

def _setup_fast_info_lo(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fil_stack_ptr", 64)
    slen = z3.BitVec("fil_stack_len", 64)
    gas = z3.BitVec("fil_gas_rem", 64)
    pc = z3.BitVec("fil_pc", 64)
    cdl = z3.BitVec("fil_cd_len", 64)
    cl = z3.BitVec("fil_code_len", 64)
    rdl = z3.BitVec("fil_rd_len", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "cd_len": cdl, "code_len": cl, "rd_len": rdl,
    })
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_CD_LEN), cdl, 8)
        .store(f + bv64(EVM_F_CODE_LEN), cl, 8)
        .store(f + bv64(EVM_F_RD_LEN), rdl, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _post_fast_info_lo(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    cdl = e.sym_addrs["cd_len"]
    cl = e.sym_addrs["code_len"]
    rdl = e.sym_addrs["rd_len"]
    slot = sp + (slen << 5)
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_op = z3.Or(op == bv64(0x36), op == bv64(0x38), op == bv64(0x3D))
    is_hit = z3.And(is_op, z3.UGE(gas, bv64(EVM_GAS_BASE)), z3.ULT(slen, bv64(EVM_STACK_MAX)))
    val = z3.If(op == bv64(0x36), cdl, z3.If(op == bv64(0x38), cl, rdl))
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_hit]) == z3.ZeroExt(192, val),
        r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_info_lo_op",
    setup=_setup_fast_info_lo,
    precond=_pre_fast_stack,
    postcond=_post_fast_info_lo,
))


# --- 6. mako_evm_fast_info_hi_op (PC 0x58 / MSIZE 0x59 / GAS 0x5A) ---

def _setup_fast_info_hi(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fih_stack_ptr", 64)
    slen = z3.BitVec("fih_stack_len", 64)
    gas = z3.BitVec("fih_gas_rem", 64)
    pc = z3.BitVec("fih_pc", 64)
    mlen = z3.BitVec("fih_mem_len", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc, "mem_len": mlen,
    })
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _post_fast_info_hi(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    mlen = e.sym_addrs["mem_len"]
    slot = sp + (slen << 5)
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_op = z3.And(z3.UGE(op, bv64(0x58)), z3.ULE(op, bv64(0x5A)))
    is_hit = z3.And(is_op, z3.UGE(gas, bv64(EVM_GAS_BASE)), z3.ULT(slen, bv64(EVM_STACK_MAX)))
    gas_after = gas - bv64(EVM_GAS_BASE)
    val = z3.If(op == bv64(0x58), pc, z3.If(op == bv64(0x59), mlen, gas_after))
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        _u256_load(r.mem, slot, [is_hit]) == z3.ZeroExt(192, val),
        r_gas == gas_after,
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_info_hi_op",
    setup=_setup_fast_info_hi,
    precond=_pre_fast_stack,
    postcond=_post_fast_info_hi,
))
