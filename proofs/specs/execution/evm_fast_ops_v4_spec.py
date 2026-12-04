"""100% formal machine-code proofs for src/execution/evm/fast_ops_v4.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_FRAME_SIZE = 304
EVM_ENV_SIZE = 224

EVM_SPEC_ECOTONE = 3
EVM_SPEC_AZUL = 9

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_GAS_REM = 48
EVM_F_CODE_PTR = 72
EVM_F_CODE_LEN = 80
EVM_F_PC = 96
EVM_F_CD_PTR = 104
EVM_F_CD_LEN = 112
EVM_F_RD_PTR = 120
EVM_F_RD_LEN = 128
EVM_F_SPEC_ID = 184
EVM_F_ADDRESS = 200
EVM_F_CALLER = 224
EVM_F_CALLVALUE = 248
EVM_F_ENV_PTR = 280

EVM_ENV_ORIGIN = 0
EVM_ENV_COINBASE = 24
EVM_ENV_GASPRICE = 48
EVM_ENV_BASEFEE = 80
EVM_ENV_BLOBBASEFEE = 112
EVM_ENV_PREVRANDAO = 144
EVM_ENV_TIMESTAMP = 176
EVM_ENV_NUMBER = 184
EVM_ENV_GASLIMIT = 192
EVM_ENV_CHAINID = 200

EVM_GAS_BASE = 2
EVM_GAS_VERYLOW = 3
EVM_GAS_LOW = 5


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


def _be32(w: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, w) for i in range(4)])


def _be64(w: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, w) for i in range(8)])


def _u256_load(mem, addr: z3.BitVecRef, extra_conds) -> z3.BitVecRef:
    w0 = mem.load(addr, 8, extra_conds=extra_conds)
    w1 = mem.load(addr + bv64(8), 8, extra_conds=extra_conds)
    w2 = mem.load(addr + bv64(16), 8, extra_conds=extra_conds)
    w3 = mem.load(addr + bv64(24), 8, extra_conds=extra_conds)
    return z3.Concat(w3, w2, w1, w0)


def _addr20_u256(mem, addr: z3.BitVecRef, extra_conds) -> z3.BitVecRef:
    b0_3 = mem.load(addr, 4, extra_conds=extra_conds)
    b4_11 = mem.load(addr + bv64(4), 8, extra_conds=extra_conds)
    b12_19 = mem.load(addr + bv64(12), 8, extra_conds=extra_conds)
    return z3.Concat(bv64(0), z3.ZeroExt(32, _be32(b0_3)), _be64(b4_11), _be64(b12_19))


def _pre_fast_stack(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        _pairwise_disjoint([(f, bv64(EVM_FRAME_SIZE)), (sp, bv64(EVM_STACK_BYTES))]),
    )


def _pre_fast_env(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    env = st.sym_addrs["env_ptr"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        _pairwise_disjoint([
            (f, bv64(EVM_FRAME_SIZE)),
            (sp, bv64(EVM_STACK_BYTES)),
            (env, bv64(EVM_ENV_SIZE)),
        ]),
    )


# --- 1. mako_evm_fast_divmod_op (DIV 0x04, MOD 0x06, 64-bit fast path) ---

def _setup_fast_divmod(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fdm_stack_ptr", 64)
    slen = z3.BitVec("fdm_stack_len", 64)
    gas = z3.BitVec("fdm_gas_rem", 64)
    pc = z3.BitVec("fdm_pc", 64)
    a0, a1, a2, a3 = [z3.BitVec(f"fdm_a{k}", 64) for k in range(4)]
    b0, b1, b2, b3 = [z3.BitVec(f"fdm_b{k}", 64) for k in range(4)]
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


def _post_fast_divmod(e: SymState, r: SymState) -> z3.BoolRef:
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

    hi_zero = (a1 | a2 | a3 | b1 | b2 | b3) == bv64(0)
    is_hit = z3.And(
        z3.Or(op == bv64(0x04), op == bv64(0x06)),
        z3.UGE(gas, bv64(EVM_GAS_LOW)),
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        hi_zero,
    )
    sec_addr = sp + ((slen - bv64(1)) << 5) - bv64(32)
    q = z3.UDiv(a0, b0)
    res_nz = z3.If(op == bv64(0x04), q, a0 - q * b0)
    exp_lo = z3.If(b0 == bv64(0), bv64(0), res_nz)
    exp_u256 = z3.ZeroExt(192, exp_lo)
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
    name="mako_evm_fast_divmod_op",
    setup=_setup_fast_divmod,
    precond=_pre_fast_stack,
    postcond=_post_fast_divmod,
))


# --- 2. mako_evm_fast_clz_op (CLZ 0x1E, EIP-7939 Azul+) ---

def _setup_fast_clz(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fclz_stack_ptr", 64)
    slen = z3.BitVec("fclz_stack_len", 64)
    gas = z3.BitVec("fclz_gas_rem", 64)
    pc = z3.BitVec("fclz_pc", 64)
    spec = z3.BitVec("fclz_spec", 64)
    a0, a1, a2, a3 = [z3.BitVec(f"fclz_a{k}", 64) for k in range(4)]
    top_addr = sp + ((slen - bv64(1)) << 5)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc, "spec": spec,
        "a0": a0, "a1": a1, "a2": a2, "a3": a3,
    })
    st.mem = (
        st.mem.store(top_addr, a0, 8)
        .store(top_addr + bv64(8), a1, 8)
        .store(top_addr + bv64(16), a2, 8)
        .store(top_addr + bv64(24), a3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_SPEC_ID), spec, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _post_fast_clz(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    spec = e.sym_addrs["spec"]
    a = z3.Concat(e.sym_addrs["a3"], e.sym_addrs["a2"], e.sym_addrs["a1"], e.sym_addrs["a0"])
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    is_hit = z3.And(
        op == bv64(0x1E),
        z3.UGE(spec, bv64(EVM_SPEC_AZUL)),
        z3.UGE(gas, bv64(EVM_GAS_LOW)),
        z3.UGE(slen, bv64(1)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
    )
    top_addr = sp + ((slen - bv64(1)) << 5)
    out_u256 = _u256_load(r.mem, top_addr, [is_hit])
    res = z3.Extract(63, 0, out_u256)
    clz_checks = [
        z3.Extract(255, 64, out_u256) == z3.BitVecVal(0, 192),
        z3.ULE(res, bv64(256)),
        z3.Implies(a == z3.BitVecVal(0, 256), res == bv64(256)),
    ]
    for k in range(256):
        bit_k = z3.Extract(255 - k, 255 - k, a) == z3.BitVecVal(1, 1)
        hi_z = z3.Extract(255, 256 - k, a) == z3.BitVecVal(0, k) if k > 0 else z3.BoolVal(True)
        clz_checks.append(z3.Implies(z3.And(bit_k, hi_z), res == bv64(k)))

    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_LOW),
        r_slen == slen,
        r_pc == pc + bv64(1),
        *clz_checks,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_clz_op",
    setup=_setup_fast_clz,
    precond=_pre_fast_stack,
    postcond=_post_fast_clz,
))


# --- 3. mako_evm_fast_env_addr_op (ADDRESS, ORIGIN, CALLER, COINBASE) ---

def _setup_fast_env_common(st: SymState, pfx: str, with_spec: bool = False) -> None:
    f = st.regs[0]
    sp = z3.BitVec(f"{pfx}_stack_ptr", 64)
    slen = z3.BitVec(f"{pfx}_stack_len", 64)
    gas = z3.BitVec(f"{pfx}_gas_rem", 64)
    pc = z3.BitVec(f"{pfx}_pc", 64)
    env = z3.BitVec(f"{pfx}_env_ptr", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc, "env_ptr": env,
    })
    mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_ENV_PTR), env, 8)
    )
    if with_spec:
        spec = z3.BitVec(f"{pfx}_spec", 64)
        st.sym_addrs["spec"] = spec
        mem = mem.store(f + bv64(EVM_F_SPEC_ID), spec, 8)
    st.mem = mem
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("env", env, bv64(EVM_ENV_SIZE), writable=False))


def _post_fast_env_addr(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    env = e.sym_addrs["env_ptr"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    ok_base = z3.And(z3.UGE(gas, bv64(EVM_GAS_BASE)), z3.ULT(slen, bv64(EVM_STACK_MAX)))
    is_addr = z3.And(op == bv64(0x30), ok_base)
    is_orig = z3.And(op == bv64(0x32), env != bv64(0), ok_base)
    is_call = z3.And(op == bv64(0x33), ok_base)
    is_coin = z3.And(op == bv64(0x41), env != bv64(0), ok_base)
    is_hit = z3.Or(is_addr, is_orig, is_call, is_coin)

    slot = sp + (slen << 5)
    slen_c = [z3.ULT(slen, bv64(EVM_STACK_MAX))]
    env_c = [env != bv64(0)]
    exp = z3.If(
        op == bv64(0x30), _addr20_u256(e.mem, f + bv64(EVM_F_ADDRESS), []),
        z3.If(
            op == bv64(0x33), _addr20_u256(e.mem, f + bv64(EVM_F_CALLER), []),
            z3.If(
                op == bv64(0x32), _addr20_u256(e.mem, env + bv64(EVM_ENV_ORIGIN), env_c),
                _addr20_u256(e.mem, env + bv64(EVM_ENV_COINBASE), env_c),
            ),
        ),
    )
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, slot, slen_c) == exp,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_env_addr_op",
    setup=lambda st: _setup_fast_env_common(st, "fea"),
    precond=_pre_fast_env,
    postcond=_post_fast_env_addr,
))


# --- 4. mako_evm_fast_env_u256_op (CALLVALUE, GASPRICE, PREVRANDAO, BASEFEE, BLOBBASEFEE) ---

def _post_fast_env_u256(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    env = e.sym_addrs["env_ptr"]
    spec = e.sym_addrs["spec"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    ok_base = z3.And(z3.UGE(gas, bv64(EVM_GAS_BASE)), z3.ULT(slen, bv64(EVM_STACK_MAX)))
    is_val = z3.And(op == bv64(0x34), ok_base)
    is_gp = z3.And(op == bv64(0x3A), env != bv64(0), ok_base)
    is_prev = z3.And(op == bv64(0x44), env != bv64(0), ok_base)
    is_bf = z3.And(op == bv64(0x48), env != bv64(0), ok_base)
    is_bbf = z3.And(op == bv64(0x4A), z3.UGE(spec, bv64(EVM_SPEC_ECOTONE)), env != bv64(0), ok_base)
    is_hit = z3.Or(is_val, is_gp, is_prev, is_bf, is_bbf)

    slot = sp + (slen << 5)
    slen_c = [z3.ULT(slen, bv64(EVM_STACK_MAX))]
    env_c = [env != bv64(0)]
    exp = z3.If(
        op == bv64(0x34), _u256_load(e.mem, f + bv64(EVM_F_CALLVALUE), []),
        z3.If(
            op == bv64(0x3A), _u256_load(e.mem, env + bv64(EVM_ENV_GASPRICE), env_c),
            z3.If(
                op == bv64(0x44), _u256_load(e.mem, env + bv64(EVM_ENV_PREVRANDAO), env_c),
                z3.If(
                    op == bv64(0x48), _u256_load(e.mem, env + bv64(EVM_ENV_BASEFEE), env_c),
                    _u256_load(e.mem, env + bv64(EVM_ENV_BLOBBASEFEE), env_c),
                ),
            ),
        ),
    )
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, slot, slen_c) == exp,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_env_u256_op",
    setup=lambda st: _setup_fast_env_common(st, "feu", with_spec=True),
    precond=_pre_fast_env,
    postcond=_post_fast_env_u256,
))


# --- 5. mako_evm_fast_env_u64_op (TIMESTAMP, NUMBER, GASLIMIT, CHAINID) ---

def _post_fast_env_u64(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    sp = e.sym_addrs["stack_ptr"]
    slen = e.sym_addrs["stack_len"]
    gas = e.sym_addrs["gas_rem"]
    pc = e.sym_addrs["pc"]
    env = e.sym_addrs["env_ptr"]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    ok_op = z3.Or(op == bv64(0x42), op == bv64(0x43), op == bv64(0x45), op == bv64(0x46))
    is_hit = z3.And(
        env != bv64(0), ok_op,
        z3.UGE(gas, bv64(EVM_GAS_BASE)), z3.ULT(slen, bv64(EVM_STACK_MAX)),
    )
    slot = sp + (slen << 5)
    slen_c = [z3.ULT(slen, bv64(EVM_STACK_MAX))]
    env_c = [env != bv64(0)]
    exp_w0 = z3.If(
        op == bv64(0x42), e.mem.load(env + bv64(EVM_ENV_TIMESTAMP), 8, extra_conds=env_c),
        z3.If(
            op == bv64(0x43), e.mem.load(env + bv64(EVM_ENV_NUMBER), 8, extra_conds=env_c),
            z3.If(
                op == bv64(0x45), e.mem.load(env + bv64(EVM_ENV_GASLIMIT), 8, extra_conds=env_c),
                e.mem.load(env + bv64(EVM_ENV_CHAINID), 8, extra_conds=env_c),
            ),
        ),
    )
    exp = z3.ZeroExt(192, exp_w0)
    hit_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_BASE),
        r_slen == slen + bv64(1),
        r_pc == pc + bv64(1),
        _u256_load(r.mem, slot, slen_c) == exp,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_hit, hit_post, miss_post)


register_spec(ProofSpec(
    name="mako_evm_fast_env_u64_op",
    setup=lambda st: _setup_fast_env_common(st, "fe6"),
    precond=_pre_fast_env,
    postcond=_post_fast_env_u64,
))


# --- 6. mako_evm_fast_datacopy_op (CALLDATACOPY 0x37, CODECOPY 0x39) ---

def _setup_fast_copy_args(st: SymState, pfx: str, sp, slen):
    sz = [z3.BitVec(f"{pfx}_sz{k}", 64) for k in range(4)]
    so = [z3.BitVec(f"{pfx}_so{k}", 64) for k in range(4)]
    do = [z3.BitVec(f"{pfx}_do{k}", 64) for k in range(4)]
    base = sp + ((slen - bv64(3)) << 5)
    mem = st.mem
    for k in range(4):
        mem = mem.store(base + bv64(8 * k), sz[k], 8)
        mem = mem.store(base + bv64(32 + 8 * k), so[k], 8)
        mem = mem.store(base + bv64(64 + 8 * k), do[k], 8)
    st.mem = mem
    for k in range(4):
        st.sym_addrs[f"sz{k}"] = sz[k]
        st.sym_addrs[f"so{k}"] = so[k]
        st.sym_addrs[f"do{k}"] = do[k]


def _copy_gas(sz0: z3.BitVecRef) -> z3.BitVecRef:
    words = z3.LShR(sz0 + bv64(31), 5)
    return bv64(EVM_GAS_VERYLOW) + words + (words << 1)


def _setup_fast_datacopy(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fdc_stack_ptr", 64)
    slen = z3.BitVec("fdc_stack_len", 64)
    gas = z3.BitVec("fdc_gas_rem", 64)
    pc = z3.BitVec("fdc_pc", 64)
    mptr = z3.BitVec("fdc_mem_ptr", 64)
    mlen = z3.BitVec("fdc_mem_len", 64)
    cd_ptr = z3.BitVec("fdc_cd_ptr", 64)
    cd_len = z3.BitVec("fdc_cd_len", 64)
    code_ptr = z3.BitVec("fdc_code_ptr", 64)
    code_len = z3.BitVec("fdc_code_len", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "mem_ptr": mptr, "mem_len": mlen, "op0": st.regs[1],
        "cd_ptr": cd_ptr, "cd_len": cd_len, "code_ptr": code_ptr, "code_len": code_len,
    })
    _setup_fast_copy_args(st, "fdc", sp, slen)
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_PTR), mptr, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_CD_PTR), cd_ptr, 8)
        .store(f + bv64(EVM_F_CD_LEN), cd_len, 8)
        .store(f + bv64(EVM_F_CODE_PTR), code_ptr, 8)
        .store(f + bv64(EVM_F_CODE_LEN), code_len, 8)
    )
    st.regions.extend([
        MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True),
        MemRegion("mem", mptr, mlen, writable=True),
        MemRegion("cd", cd_ptr, cd_len, writable=False),
        MemRegion("code", code_ptr, code_len, writable=False),
    ])


def _pre_fast_datacopy(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    cd_ptr, cd_len = st.sym_addrs["cd_ptr"], st.sym_addrs["cd_len"]
    code_ptr, code_len = st.sym_addrs["code_ptr"], st.sym_addrs["code_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(mlen, bv64(1 << 40)),
        z3.ULE(cd_len, bv64(1 << 40)),
        z3.ULE(code_len, bv64(1 << 40)),
        _pairwise_disjoint([
            (f, bv64(EVM_FRAME_SIZE)),
            (sp, bv64(EVM_STACK_BYTES)),
            (mptr, mlen),
            (cd_ptr, cd_len),
            (code_ptr, code_len),
        ]),
    )


def _ch_fast_datacopy(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_bytes_copy":
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    op = st.sym_addrs["op0"]
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    sptr = z3.If(op == bv64(0x37), st.sym_addrs["cd_ptr"], st.sym_addrs["code_ptr"])
    slen = z3.If(op == bv64(0x37), st.sym_addrs["cd_len"], st.sym_addrs["code_len"])
    sz0, so0, do0 = st.sym_addrs["sz0"], st.sym_addrs["so0"], st.sym_addrs["do0"]
    obligations.append((
        f"fdc_copy_exact_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                st.regs[0] == mptr + do0,
                st.regs[1] == sptr + so0,
                st.regs[2] == sz0,
                sz0 != bv64(0),
                sz0 != bv64(32),
                z3.ULE(do0 + sz0, mlen),
                z3.ULE(so0 + sz0, slen),
            ),
        ),
    ))
    clobber_caller_saved(st, f"fdc_cp_{st.steps}")
    st.sym_addrs["called_copy"] = bv64(1)


def _post_fast_datacopy(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    slen, gas, pc = e.sym_addrs["stack_len"], e.sym_addrs["gas_rem"], e.sym_addrs["pc"]
    mptr, mlen = e.sym_addrs["mem_ptr"], e.sym_addrs["mem_len"]
    sptr = z3.If(op == bv64(0x37), e.sym_addrs["cd_ptr"], e.sym_addrs["code_ptr"])
    src_len = z3.If(op == bv64(0x37), e.sym_addrs["cd_len"], e.sym_addrs["code_len"])
    sz0, sz1, sz2, sz3 = [e.sym_addrs[f"sz{k}"] for k in range(4)]
    so0, so1, so2, so3 = [e.sym_addrs[f"so{k}"] for k in range(4)]
    do0, do1, do2, do3 = [e.sym_addrs[f"do{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    op_ok = z3.Or(op == bv64(0x37), op == bv64(0x39))
    s_ok = z3.And(z3.UGE(slen, bv64(3)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    sz_hi_z = (sz1 | sz2 | sz3) == bv64(0)
    is_zero = z3.And(op_ok, z3.UGE(gas, bv64(EVM_GAS_VERYLOW)), s_ok, sz_hi_z, sz0 == bv64(0))
    cost = _copy_gas(sz0)
    is_pos = z3.And(
        op_ok, s_ok, sz_hi_z, sz0 != bv64(0),
        z3.LShR(sz0, 24) == bv64(0),
        z3.UGE(gas, cost),
        mptr != bv64(0), sptr != bv64(0),
        (so1 | so2 | so3 | do1 | do2 | do3) == bv64(0),
        z3.LShR(mlen, 24) == bv64(0), z3.LShR(src_len, 24) == bv64(0),
        z3.LShR(do0, 24) == bv64(0), z3.LShR(so0, 24) == bv64(0),
        z3.ULE(do0 + sz0, mlen), z3.ULE(so0 + sz0, src_len),
    )
    is_32 = z3.And(is_pos, sz0 == bv64(32))
    cd_ptr, cd_len = e.sym_addrs["cd_ptr"], e.sym_addrs["cd_len"]
    code_ptr, code_len = e.sym_addrs["code_ptr"], e.sym_addrs["code_len"]
    if "called_copy" in r.sym_addrs:
        copy32_eq = z3.Not(is_32)
    else:
        exp32 = z3.If(
            op == bv64(0x37),
            _u256_load(e.mem, cd_ptr + so0, [is_32, op == bv64(0x37)]),
            _u256_load(e.mem, code_ptr + so0, [is_32, op == bv64(0x39)]),
        )
        copy32_eq = z3.Implies(is_32, _u256_load(r.mem, mptr + do0, [is_32]) == exp32)
    zero_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
    )
    pos_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - cost,
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
        copy32_eq,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_pos, pos_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_datacopy_op",
    setup=_setup_fast_datacopy,
    precond=_pre_fast_datacopy,
    call_handler=_ch_fast_datacopy,
    postcond=_post_fast_datacopy,
))


# --- 7. mako_evm_fast_rdcopy_op (RETURNDATACOPY 0x3E, EIP-211) ---

def _setup_fast_rdcopy(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("frc_stack_ptr", 64)
    slen = z3.BitVec("frc_stack_len", 64)
    gas = z3.BitVec("frc_gas_rem", 64)
    pc = z3.BitVec("frc_pc", 64)
    mptr = z3.BitVec("frc_mem_ptr", 64)
    mlen = z3.BitVec("frc_mem_len", 64)
    rd_ptr = z3.BitVec("frc_rd_ptr", 64)
    rd_len = z3.BitVec("frc_rd_len", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc,
        "mem_ptr": mptr, "mem_len": mlen, "rd_ptr": rd_ptr, "rd_len": rd_len,
    })
    _setup_fast_copy_args(st, "frc", sp, slen)
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_PTR), mptr, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_RD_PTR), rd_ptr, 8)
        .store(f + bv64(EVM_F_RD_LEN), rd_len, 8)
    )
    st.regions.extend([
        MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True),
        MemRegion("mem", mptr, mlen, writable=True),
        MemRegion("rd", rd_ptr, rd_len, writable=False),
    ])


def _pre_fast_rdcopy(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    rd_ptr, rd_len = st.sym_addrs["rd_ptr"], st.sym_addrs["rd_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(mlen, bv64(1 << 40)),
        z3.ULE(rd_len, bv64(1 << 40)),
        _pairwise_disjoint([
            (f, bv64(EVM_FRAME_SIZE)),
            (sp, bv64(EVM_STACK_BYTES)),
            (mptr, mlen),
            (rd_ptr, rd_len),
        ]),
    )


def _ch_fast_rdcopy(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_bytes_copy":
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    rd_ptr, rd_len = st.sym_addrs["rd_ptr"], st.sym_addrs["rd_len"]
    sz0, so0, do0 = st.sym_addrs["sz0"], st.sym_addrs["so0"], st.sym_addrs["do0"]
    obligations.append((
        f"frc_copy_exact_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                st.regs[0] == mptr + do0,
                st.regs[1] == rd_ptr + so0,
                st.regs[2] == sz0,
                sz0 != bv64(0),
                sz0 != bv64(32),
                z3.ULE(do0 + sz0, mlen),
                z3.ULE(so0 + sz0, rd_len),
            ),
        ),
    ))
    clobber_caller_saved(st, f"frc_cp_{st.steps}")
    st.sym_addrs["called_copy"] = bv64(1)


def _post_fast_rdcopy(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    slen, gas, pc = e.sym_addrs["stack_len"], e.sym_addrs["gas_rem"], e.sym_addrs["pc"]
    mptr, mlen = e.sym_addrs["mem_ptr"], e.sym_addrs["mem_len"]
    rd_ptr, rd_len = e.sym_addrs["rd_ptr"], e.sym_addrs["rd_len"]
    sz0, sz1, sz2, sz3 = [e.sym_addrs[f"sz{k}"] for k in range(4)]
    so0, so1, so2, so3 = [e.sym_addrs[f"so{k}"] for k in range(4)]
    do0, do1, do2, do3 = [e.sym_addrs[f"do{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    eip211_ok = z3.And(
        op == bv64(0x3E),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(3)), z3.ULE(slen, bv64(EVM_STACK_MAX)),
        (sz1 | sz2 | sz3 | so1 | so2 | so3) == bv64(0),
        z3.LShR(sz0, 24) == bv64(0), z3.LShR(so0, 24) == bv64(0),
        z3.LShR(rd_len, 24) == bv64(0),
        z3.ULE(so0 + sz0, rd_len),
    )
    is_zero = z3.And(eip211_ok, sz0 == bv64(0))
    cost = _copy_gas(sz0)
    is_pos = z3.And(
        eip211_ok, sz0 != bv64(0),
        z3.UGE(gas, cost),
        rd_ptr != bv64(0), mptr != bv64(0),
        z3.LShR(mlen, 24) == bv64(0),
        (do1 | do2 | do3) == bv64(0),
        z3.LShR(do0, 24) == bv64(0),
        z3.ULE(do0 + sz0, mlen),
    )
    is_32 = z3.And(is_pos, sz0 == bv64(32))
    if "called_copy" in r.sym_addrs:
        copy32_eq = z3.Not(is_32)
    else:
        copy32_eq = z3.Implies(
            is_32,
            _u256_load(r.mem, mptr + do0, [is_32]) == _u256_load(e.mem, rd_ptr + so0, [is_32]),
        )
    zero_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
    )
    pos_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - cost,
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
        copy32_eq,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_pos, pos_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_rdcopy_op",
    setup=_setup_fast_rdcopy,
    precond=_pre_fast_rdcopy,
    call_handler=_ch_fast_rdcopy,
    postcond=_post_fast_rdcopy,
))


# --- 8. mako_evm_fast_mcopy_op (MCOPY 0x5E, EIP-5656 Ecotone+) ---

def _setup_fast_mcopy(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fmc_stack_ptr", 64)
    slen = z3.BitVec("fmc_stack_len", 64)
    gas = z3.BitVec("fmc_gas_rem", 64)
    pc = z3.BitVec("fmc_pc", 64)
    spec = z3.BitVec("fmc_spec", 64)
    mptr = z3.BitVec("fmc_mem_ptr", 64)
    mlen = z3.BitVec("fmc_mem_len", 64)
    st.sym_addrs.update({
        "stack_ptr": sp, "stack_len": slen, "gas_rem": gas, "pc": pc, "spec": spec,
        "mem_ptr": mptr, "mem_len": mlen,
    })
    _setup_fast_copy_args(st, "fmc", sp, slen)
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_PTR), mptr, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
        .store(f + bv64(EVM_F_SPEC_ID), spec, 8)
    )
    st.regions.extend([
        MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True),
        MemRegion("mem", mptr, mlen, writable=True),
    ])


def _pre_fast_mcopy(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["stack_ptr"]
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    return z3.And(
        z3.ULE(st.sym_addrs["stack_len"], bv64(EVM_STACK_MAX)),
        z3.ULE(mlen, bv64(1 << 40)),
        _pairwise_disjoint([
            (f, bv64(EVM_FRAME_SIZE)),
            (sp, bv64(EVM_STACK_BYTES)),
            (mptr, mlen),
        ]),
    )


def _ch_fast_mcopy(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_evm_mem_copy_bytes":
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    mptr, mlen = st.sym_addrs["mem_ptr"], st.sym_addrs["mem_len"]
    sz0, so0, do0 = st.sym_addrs["sz0"], st.sym_addrs["so0"], st.sym_addrs["do0"]
    obligations.append((
        f"fmc_copy_exact_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                st.regs[0] == mptr + do0,
                st.regs[1] == mptr + so0,
                st.regs[2] == sz0,
                sz0 != bv64(0),
                sz0 != bv64(32),
                z3.ULE(do0 + sz0, mlen),
                z3.ULE(so0 + sz0, mlen),
            ),
        ),
    ))
    clobber_caller_saved(st, f"fmc_cp_{st.steps}")
    st.sym_addrs["called_copy"] = bv64(1)


def _post_fast_mcopy(e: SymState, r: SymState) -> z3.BoolRef:
    f, op = e.regs[0], e.regs[1]
    slen, gas, pc = e.sym_addrs["stack_len"], e.sym_addrs["gas_rem"], e.sym_addrs["pc"]
    spec = e.sym_addrs["spec"]
    mptr, mlen = e.sym_addrs["mem_ptr"], e.sym_addrs["mem_len"]
    sz0, sz1, sz2, sz3 = [e.sym_addrs[f"sz{k}"] for k in range(4)]
    so0, so1, so2, so3 = [e.sym_addrs[f"so{k}"] for k in range(4)]
    do0, do1, do2, do3 = [e.sym_addrs[f"do{k}"] for k in range(4)]
    rc = r.path_conds

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=rc)
    r_slen = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=rc)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8, extra_conds=rc)

    base_ok = z3.And(
        op == bv64(0x5E),
        z3.UGE(spec, bv64(EVM_SPEC_ECOTONE)),
        z3.UGE(gas, bv64(EVM_GAS_VERYLOW)),
        z3.UGE(slen, bv64(3)), z3.ULE(slen, bv64(EVM_STACK_MAX)),
        (sz1 | sz2 | sz3) == bv64(0),
    )
    is_zero = z3.And(base_ok, sz0 == bv64(0))
    cost = _copy_gas(sz0)
    is_pos = z3.And(
        base_ok, sz0 != bv64(0),
        z3.LShR(sz0, 24) == bv64(0),
        z3.UGE(gas, cost),
        mptr != bv64(0), z3.LShR(mlen, 24) == bv64(0),
        (so1 | so2 | so3 | do1 | do2 | do3) == bv64(0),
        z3.LShR(do0, 24) == bv64(0), z3.LShR(so0, 24) == bv64(0),
        z3.ULE(do0 + sz0, mlen), z3.ULE(so0 + sz0, mlen),
    )
    is_32 = z3.And(is_pos, sz0 == bv64(32))
    if "called_copy" in r.sym_addrs:
        copy32_eq = z3.Not(is_32)
    else:
        copy32_eq = z3.Implies(
            is_32,
            _u256_load(r.mem, mptr + do0, [is_32]) == _u256_load(e.mem, mptr + so0, [is_32]),
        )
    zero_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - bv64(EVM_GAS_VERYLOW),
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
    )
    pos_post = z3.And(
        r.regs[0] == bv64(1), r_gas == gas - cost,
        r_slen == slen - bv64(3), r_pc == pc + bv64(1),
        copy32_eq,
    )
    miss_post = z3.And(r.regs[0] == bv64(0), r_gas == gas, r_slen == slen, r_pc == pc)
    return z3.If(is_zero, zero_post, z3.If(is_pos, pos_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_mcopy_op",
    setup=_setup_fast_mcopy,
    precond=_pre_fast_mcopy,
    call_handler=_ch_fast_mcopy,
    postcond=_post_fast_mcopy,
))


# --- 9. mako_evm_fast_env (dispatcher 0x30..0x4A) ---

_FAST_ENV_TARGETS = {
    "mako_evm_fast_calldataload_op",
    "mako_evm_fast_info_lo_op",
    "mako_evm_fast_datacopy_op",
    "mako_evm_fast_rdcopy_op",
    "mako_evm_fast_env_addr_op",
    "mako_evm_fast_env_u256_op",
    "mako_evm_fast_env_u64_op",
    "mako_evm_fast_blobhash_op",
}


def _fast_env_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in _FAST_ENV_TARGETS:
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fe_0x{st.pc:x}")
        clobber_caller_saved(st, f"fe_{st.steps}")
        hit = z3.BitVec(f"fe_h_{st.steps}", 64)
        st.path_conds.append(z3.Or(hit == bv64(0), hit == bv64(1)))
        st.regs[0] = hit
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_evm_fast_env",
    setup=lambda st: st.regions.append(
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True)
    ),
    call_handler=_fast_env_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
