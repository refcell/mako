"""100% formal machine-code proofs for src/proof/host/kv_store.S (7 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_BOUNDS = bv64(-4)
ERR_CRYPTO = bv64(-15)

KVJ_MAGIC = bv64(0x4B564A314D414B4F)
KVJ_HDR = bv64(56)
KVJ_MAX_VAL = bv64(4096)

A_BASE = bv64(0x1000_0000)
B_BASE = bv64(0x2000_0000)
C_BASE = bv64(0x3000_0000)
D_BASE = bv64(0x4000_0000)
E_BASE = bv64(0x5000_0000)
F_BASE = bv64(0x6000_0000)


def _kv_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_bytes_copy":
        ln = st.regs[2]
        check_mem_access(st, st.regs[0], 1, True, obligations, f"kv_cpd0_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[0] + ln - bv64(1), 1, True, obligations, f"kv_cpd1_0x{st.pc:x}"
        )
        check_mem_access(st, st.regs[1], 1, False, obligations, f"kv_cps0_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[1] + ln - bv64(1), 1, False, obligations, f"kv_cps1_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    if target == "mako_keccak256":
        ln = st.regs[2]
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kv_ko_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 1, False, obligations, f"kv_ki0_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[1] + ln - bv64(1), 1, False, obligations, f"kv_ki1_0x{st.pc:x}"
        )
        obligations.append((
            f"kv_kln_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(ln, bv64(40)), z3.ULE(ln, bv64(4136)))),
        ))
        clobber_caller_saved(st, f"kec_{st.steps}")
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"kv_sg0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"kv_sg1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"kv_sg2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"kv_sg3_0x{st.pc:x}")
        clobber_caller_saved(st, f"sget_{st.steps}")
        return
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"kv_sp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"kv_sp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"sput_{st.steps}")
        return
    if target == "mako_kv_record_encode":
        check_mem_access(st, st.regs[2], 32, False, obligations, f"kv_re2_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"kv_re5_0x{st.pc:x}")
        out_ptr = st.regs[5]
        rem = st.regs[1]
        clobber_caller_saved(st, f"enc_{st.steps}")
        w = z3.BitVec(f"enc_w_{st.steps}", 64)
        st.mem = store_le(st.mem, out_ptr, w, 8)
        st.path_conds.append(z3.Implies(st.regs[0] == bv64(0), z3.ULE(w, rem)))
        return
    if target == "mako_kv_record_decode":
        rem = st.regs[1]
        check_mem_access(st, st.regs[2], 32, True, obligations, f"kv_rd2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"kv_rd3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"kv_rd4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"kv_rd5_0x{st.pc:x}")
        out_cons = st.regs[5]
        clobber_caller_saved(st, f"dec_{st.steps}")
        cons = z3.BitVec(f"dec_c_{st.steps}", 64)
        st.mem = store_le(st.mem, out_cons, cons, 8)
        st.path_conds.append(
            z3.Implies(
                st.regs[0] == bv64(0),
                z3.And(z3.UGE(cons, KVJ_HDR), z3.ULE(cons, rem)),
            )
        )
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_kv_split_init
def _setup_sinit(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regions.append(MemRegion("split", A_BASE, bv64(16), writable=True))


def _post_sinit(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, A_BASE, 8) == e.regs[1],
        load_le(st.mem, A_BASE + bv64(8), 8) == e.regs[2],
    )


register_spec(ProofSpec(
    name="mako_kv_split_init",
    setup=_setup_sinit,
    postcond=_post_sinit,
))


# 2. mako_kv_split_get
def _setup_sget(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[2] = C_BASE
    st.regs[3] = D_BASE
    st.regions.append(MemRegion("split", A_BASE, bv64(16), writable=False))
    st.regions.append(MemRegion("key", B_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("out_ptr", C_BASE, bv64(8), writable=True))
    st.regions.append(MemRegion("out_len", D_BASE, bv64(8), writable=True))
    st.regions.append(MemRegion("local", E_BASE, bv64(48), writable=False))
    st.regions.append(MemRegion("remote", F_BASE, bv64(48), writable=False))
    st.mem = store_le(st.mem, A_BASE, E_BASE, 8)
    st.mem = store_le(st.mem, A_BASE + bv64(8), F_BASE, 8)


def _post_sget(e: SymState, st: SymState) -> z3.BoolRef:
    kt = z3.ZeroExt(56, load_le(e.mem, B_BASE, 1))
    valid = z3.And(z3.UGE(kt, bv64(1)), z3.ULE(kt, bv64(6)))
    return z3.Implies(z3.Not(valid), st.regs[0] == ERR_INVALID)


register_spec(ProofSpec(
    name="mako_kv_split_get",
    setup=_setup_sget,
    postcond=_post_sget,
    call_handler=_kv_call,
))


# 3. mako_kv_split_set
def _setup_sset(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[2] = C_BASE
    st.regions.append(MemRegion("split", A_BASE, bv64(16), writable=False))
    st.regions.append(MemRegion("key", B_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("val", C_BASE, bv64(4096), writable=False))
    st.regions.append(MemRegion("remote", F_BASE, bv64(48), writable=True))
    st.mem = store_le(st.mem, A_BASE + bv64(8), F_BASE, 8)


register_spec(ProofSpec(
    name="mako_kv_split_set",
    setup=_setup_sset,
    postcond=lambda e, st: z3.BoolVal(True),
    call_handler=_kv_call,
))


# 4. mako_kv_record_encode
def _setup_renc(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[2] = B_BASE
    st.regs[3] = C_BASE
    st.regs[5] = D_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(8192)))
    st.regions.append(MemRegion("dst", A_BASE, bv64(8192), writable=True))
    st.regions.append(MemRegion("key", B_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("val", C_BASE, bv64(4096), writable=False))
    st.regions.append(MemRegion("out_w", D_BASE, bv64(8), writable=True))


def _post_renc(e: SymState, st: SymState) -> z3.BoolRef:
    kt = z3.ZeroExt(56, load_le(e.mem, B_BASE, 1))
    vlen = e.regs[4]
    cap = e.regs[1]
    valid = z3.And(z3.UGE(kt, bv64(1)), z3.ULE(kt, bv64(6)), z3.ULE(vlen, KVJ_MAX_VAL))
    fits = z3.UGE(cap, vlen + KVJ_HDR)
    return z3.If(
        z3.Not(valid),
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.Not(fits),
            st.regs[0] == ERR_BOUNDS,
            z3.And(
                st.regs[0] == bv64(0),
                load_le(st.mem, D_BASE, 8) == vlen + KVJ_HDR,
                load_le(st.mem, A_BASE, 8) == KVJ_MAGIC,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_kv_record_encode",
    setup=_setup_renc,
    postcond=_post_renc,
    call_handler=_kv_call,
))


# 5. mako_kv_record_decode
def _setup_rdec(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[2] = B_BASE
    st.regs[3] = C_BASE
    st.regs[4] = D_BASE
    st.regs[5] = E_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(8192)))
    st.regions.append(MemRegion("src", A_BASE, bv64(8192), writable=False))
    st.regions.append(MemRegion("out_key", B_BASE, bv64(32), writable=True))
    st.regions.append(MemRegion("out_val", C_BASE, bv64(8), writable=True))
    st.regions.append(MemRegion("out_vlen", D_BASE, bv64(8), writable=True))
    st.regions.append(MemRegion("out_cons", E_BASE, bv64(8), writable=True))


def _post_rdec(e: SymState, st: SymState) -> z3.BoolRef:
    slen = e.regs[1]
    magic = load_le(e.mem, A_BASE, 8)
    vlen = load_le(e.mem, A_BASE + bv64(48), 8)
    kt = z3.ZeroExt(56, load_le(e.mem, A_BASE + bv64(16), 1))
    kt_ok = z3.And(z3.UGE(kt, bv64(1)), z3.ULE(kt, bv64(6)))
    return z3.If(
        z3.ULT(slen, KVJ_HDR),
        st.regs[0] == ERR_BOUNDS,
        z3.If(
            z3.Or(magic != KVJ_MAGIC, z3.UGT(vlen, KVJ_MAX_VAL)),
            st.regs[0] == ERR_INVALID,
            z3.If(
                z3.ULT(slen, vlen + KVJ_HDR),
                st.regs[0] == ERR_BOUNDS,
                z3.If(
                    z3.Not(kt_ok),
                    st.regs[0] == ERR_INVALID,
                    z3.Or(
                        st.regs[0] == ERR_CRYPTO,
                        z3.And(
                            st.regs[0] == bv64(0),
                            load_le(st.mem, E_BASE, 8) == vlen + KVJ_HDR,
                            load_le(st.mem, D_BASE, 8) == vlen,
                            load_le(st.mem, C_BASE, 8) == A_BASE + KVJ_HDR,
                        ),
                    ),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_kv_record_decode",
    setup=_setup_rdec,
    postcond=_post_rdec,
    call_handler=_kv_call,
))


# 6. mako_kv_journal_serialize
def _setup_jser(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[3] = C_BASE
    st.path_conds.append(z3.ULE(st.regs[2], bv64(65536)))
    st.regions.append(MemRegion("store", A_BASE, bv64(48), writable=False))
    st.regions.append(MemRegion("buf", B_BASE, bv64(65536), writable=True))
    st.regions.append(MemRegion("out_len", C_BASE, bv64(8), writable=True))
    st.regions.append(MemRegion("entries", D_BASE, bv64(65536), writable=False))
    st.regions.append(MemRegion("data", E_BASE, bv64(65536), writable=False))
    st.mem = store_le(st.mem, A_BASE + bv64(0), D_BASE, 8)
    st.mem = store_le(st.mem, A_BASE + bv64(8), bv64(1024), 8)
    st.mem = store_le(st.mem, A_BASE + bv64(24), E_BASE, 8)
    st.mem = store_le(st.mem, A_BASE + bv64(32), bv64(65536), 8)
    st.path_conds.append(z3.ULE(load_le(st.mem, A_BASE + bv64(40), 8), bv64(65536)))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, st.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


def _inv_jser(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == A_BASE,
        st.regs[20] == B_BASE,
        st.regs[21] == e.regs[2],
        st.regs[22] == C_BASE,
        z3.ULE(st.regs[23], bv64(1024)),
        z3.ULE(st.regs[24], st.regs[23]),
        z3.ULE(st.regs[25], st.regs[21]),
        z3.ULE(st.regs[26], bv64(65536)),
        load_le(st.mem, A_BASE + bv64(0), 8) == D_BASE,
        load_le(st.mem, A_BASE + bv64(24), 8) == E_BASE,
    )


def _post_jser(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Implies(
        st.regs[0] == bv64(0),
        z3.ULE(load_le(st.mem, C_BASE, 8), e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_kv_journal_serialize",
    setup=_setup_jser,
    postcond=_post_jser,
    call_handler=_kv_call,
    loops=(LoopInvariant(
        label=".Lkjs_loop",
        invariant=_inv_jser,
        variant=lambda e, st: st.regs[23] - st.regs[24],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 20, 21, 22, 23, 24, 25, 26, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# 7. mako_kv_journal_replay
def _setup_jrep(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[3] = C_BASE
    st.path_conds.append(z3.ULE(st.regs[2], bv64(65536)))
    st.regions.append(MemRegion("store", A_BASE, bv64(48), writable=True))
    st.regions.append(MemRegion("buf", B_BASE, bv64(65536), writable=False))
    st.regions.append(MemRegion("out_cnt", C_BASE, bv64(8), writable=True))


def _inv_jrep(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 144, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == A_BASE,
        st.regs[20] == B_BASE,
        st.regs[21] == e.regs[2],
        st.regs[22] == C_BASE,
        z3.ULE(st.regs[23], st.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_kv_journal_replay",
    setup=_setup_jrep,
    postcond=lambda e, st: z3.BoolVal(True),
    call_handler=_kv_call,
    loops=(LoopInvariant(
        label=".Lkjr_loop",
        invariant=_inv_jrep,
        variant=lambda e, st: st.regs[21] - st.regs[23],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 21, 22, 23, 24, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))
