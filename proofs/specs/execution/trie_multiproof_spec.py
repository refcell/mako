"""100% formal machine-code proofs for src/execution/trie/multiproof.S (MPT MultiProof)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MP_SIZE = bv64(64)
_MP_NODE_SIZE = bv64(64)
_MP_TGT_SIZE = bv64(32)
_MP_ARES_SIZE = bv64(256)
_MPT_SIZE = bv64(5552)
_MPT_NODE_SIZE = bv64(512)
_DB_SIZE = bv64(256)
_SCR_SIZE = bv64(64)
_PCTX_SIZE = bv64(96)
_MAX_NODES = bv64(1 << 20)
_MAX_ARENA = bv64(1 << 24)
_MAX_SLOTS = bv64(1 << 16)
_MAX_TARGETS = bv64(1 << 16)
_ERR_INVALID = bv64((-1) & ((1 << 64) - 1))
_ERR_BOUNDS = bv64((-4) & ((1 << 64) - 1))
_ERR_NOT_FOUND = bv64((-13) & ((1 << 64) - 1))
_ERR_FULL = bv64((-14) & ((1 << 64) - 1))


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, st.mem.load(st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    m_base: z3.ArrayRef, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    sm = SymMem(m_base)
    for off, val in saved:
        sm = sm.store(sp + bv64(off), val, 8)
    return sm


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...],
    extra_slots: Tuple[Tuple[int, z3.BitVecRef], ...] = (),
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        eqs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == e.regs[rnum])
    for off, val in extra_slots:
        eqs.append(load_le(st.mem, st.sp + bv64(off), 8) == val)
    return eqs


def _make_mp_call_handler(n_qwords: int, preserve_qwords: int | None = None):
    pq = n_qwords if preserve_qwords is None else preserve_qwords

    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        saved = _preserve_stack(st, pq)
        stk_reg = MemRegion("stk", st.sp, bv64(n_qwords * 8), writable=True)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_reg(a, sz, stk_reg), *[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(
                _in_reg(a, sz, stk_reg),
                *[_in_reg(a, sz, r) for r in st.regions if r.writable],
            )

        def _havoc(tag: str) -> None:
            st.mem = _restore_stack(z3.Array(f"{tag}_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"{tag}_{st.steps}")

        if target == "mako_trie_eq32":
            obligations.append((
                f"mp_eq32_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"mpeq_{st.steps}")
            res = z3.BitVec(f"mpeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_trie_empty_root":
            obligations.append((
                f"mp_er_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], bv64(32))),
            ))
            _havoc("mper")
            return
        if target == "mako_keccak256":
            obligations.append((
                f"mp_kec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            _havoc("mpkec")
            return
        if target == "mako_u256_to_be":
            obligations.append((
                f"mp_u2b_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            _havoc("mpu2b")
            return
        if target == "mako_trie_memcpy":
            obligations.append((
                f"mp_mc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            _havoc("mpmc")
            return
        if target == "mako_trie_key_to_nibbles":
            obligations.append((
                f"mp_k2n_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(st.regs[2], bv64(32)),
                    _any_w(st.regs[0], bv64(64)),
                    _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            klen = st.regs[2]
            _havoc("mpk2n")
            st.regs[0] = klen * bv64(2)
            return
        if target == "mako_trie_mp_find":
            obligations.append((
                f"mp_fnd_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _MP_SIZE), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"mpfnd_{st.steps}")
            res = z3.BitVec(f"mpfnd_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(z3.ULT(res, _MAX_NODES), res == _ERR_NOT_FOUND))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_bump_dup":
            obligations.append((
                f"mp_bdup_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE), z3.ULT(st.regs[1], _MAX_NODES),
                )),
            ))
            idx = st.regs[1]
            _havoc("mpbdup")
            st.regs[0] = idx
            return
        if target == "mako_trie_mp_insert":
            obligations.append((
                f"mp_ins_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            _havoc("mpins")
            res = z3.BitVec(f"mpins_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULT(res, _MAX_NODES),
                res == _ERR_INVALID, res == _ERR_BOUNDS, res == _ERR_FULL,
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_add_ref":
            obligations.append((
                f"mp_aref_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _MP_SIZE)),
            ))
            _havoc("mparef")
            res = z3.BitVec(f"mparef_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULT(res, _MAX_NODES), res == _ERR_INVALID, res == _ERR_FULL,
            ))
            st.regs[0] = res
            return
        if target == "mako_mpt_encode_node_rlp":
            obligations.append((
                f"mp_enc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE), _any_r(st.regs[1], _MPT_NODE_SIZE),
                )),
            ))
            _havoc("mpenc")
            res = z3.BitVec(f"mpenc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.And(z3.UGT(res, bv64(0)), z3.ULE(res, bv64(1024))),
                z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_mpt_root":
            obligations.append((
                f"mp_root_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE), _any_w(st.regs[1], bv64(32)),
                )),
            ))
            _havoc("mproot")
            res = z3.BitVec(f"mproot_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_emit_node":
            obligations.append((
                f"mp_emit_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _MPT_SIZE),
                    _any_r(st.regs[2], _MPT_NODE_SIZE),
                    z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(1)),
                )),
            ))
            _havoc("mpemit")
            res = z3.BitVec(f"mpemit_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(1),
                z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_proof_next_node":
            obligations.append((
                f"mp_nxt_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _MPT_NODE_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_w(st.regs[3], bv64(8)),
                )),
            ))
            _havoc("mpnxt")
            st.regs[0] = z3.BitVec(f"mpnxt_r_{st.steps}", 64)
            return
        if target == "mako_trie_mp_gen_walk":
            obligations.append((
                f"mp_gw_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _MPT_SIZE),
                    _any_r(st.regs[2], st.regs[3]),
                    z3.ULE(st.regs[3], bv64(64)),
                )),
            ))
            _havoc("mpgw")
            res = z3.BitVec(f"mpgw_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULE(res, bv64(65)), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_gen_key":
            obligations.append((
                f"mp_gk_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _MPT_SIZE),
                    _any_r(st.regs[2], st.regs[3]),
                    z3.ULE(st.regs[3], bv64(32)),
                )),
            ))
            _havoc("mpgk")
            res = z3.BitVec(f"mpgk_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULE(res, bv64(65)), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_pctx_is_inline":
            obligations.append((
                f"mp_inl_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], _PCTX_SIZE)),
            ))
            clobber_caller_saved(st, f"mpinl_{st.steps}")
            res = z3.BitVec(f"mpinl_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_fetch_hashed":
            obligations.append((
                f"mp_fh_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _PCTX_SIZE),
                    z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(1)),
                )),
            ))
            _havoc("mpfh")
            res = z3.BitVec(f"mpfh_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == _ERR_NOT_FOUND, res == _ERR_INVALID,
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_record_path":
            obligations.append((
                f"mp_rp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.Or(st.regs[0] == bv64(0), _any_w(st.regs[0], st.regs[1] * bv64(16))),
                    _any_r(st.regs[3], _PCTX_SIZE),
                )),
            ))
            _havoc("mprp")
            res = z3.BitVec(f"mprp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == _ERR_BOUNDS))
            st.regs[0] = res
            return
        if target == "mako_trie_proof_decode_ctx":
            obligations.append((
                f"mp_dec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _PCTX_SIZE), _any_w(st.regs[1], bv64(544)),
                )),
            ))
            _havoc("mpdec")
            res = z3.BitVec(f"mpdec_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(2), res == bv64(17),
                z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target in ("mako_trie_proof_step_branch", "mako_trie_proof_step_kv"):
            obligations.append((
                f"mp_stp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(544)), _any_w(st.regs[1], _PCTX_SIZE),
                )),
            ))
            _havoc("mpstp")
            res = z3.BitVec(f"mpstp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(1), res == bv64(2),
                z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_verify_loop":
            obligations.append((
                f"mp_vl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _PCTX_SIZE),
                    z3.Or(st.regs[2] == bv64(0), _any_w(st.regs[2], st.regs[3] * bv64(16))),
                    z3.Or(st.regs[4] == bv64(0), _any_w(st.regs[4], bv64(8))),
                )),
            ))
            ctx_ptr = st.regs[1]
            pc_ptr = st.regs[4]
            _havoc("mpvl")
            res = z3.BitVec(f"mpvl_r_{st.steps}", 64)
            vptr = z3.BitVec(f"mpvl_vp_{st.steps}", 64)
            vlen = z3.BitVec(f"mpvl_vl_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(1),
                z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.path_conds.append(z3.ULE(vlen, bv64(1024)))
            st.regions.append(MemRegion(f"mpvl_val_{st.steps}", vptr, vlen, writable=False))
            st.mem = st.mem.store(ctx_ptr + bv64(32), vptr, 8)
            st.mem = st.mem.store(ctx_ptr + bv64(40), vlen, 8)
            if not z3.is_true(z3.simplify(pc_ptr == bv64(0))):
                pcount = z3.BitVec(f"mpvl_pc_{st.steps}", 64)
                st.path_conds.append(z3.ULE(pcount, bv64(65)))
                st.mem = st.mem.store(pc_ptr, pcount, 8)
            st.regs[0] = res
            return
        if target == "mako_trie_mp_verify_key":
            obligations.append((
                f"mp_vk_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    _any_r(st.regs[2], st.regs[3]),
                    z3.ULE(st.regs[3], bv64(32)),
                    _any_w(st.regs[4], st.regs[5]),
                )),
            ))
            cap = st.regs[5]
            _havoc("mpvk")
            res = z3.BitVec(f"mpvk_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULE(res, cap), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_db_compute_storage_root":
            obligations.append((
                f"mp_csr_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _DB_SIZE),
                    _any_r(st.regs[1], bv64(20)),
                    _any_w(st.regs[2], bv64(32)),
                    _any_w(st.regs[3], _MPT_SIZE),
                    _any_w(st.regs[4], st.regs[5] * _MPT_NODE_SIZE),
                )),
            ))
            _havoc("mpcsr")
            res = z3.BitVec(f"mpcsr_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_db_compute_state_root":
            obligations.append((
                f"mp_str_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE),
                    _any_w(st.regs[1], bv64(32)),
                    _any_r(st.regs[2], _SCR_SIZE),
                )),
            ))
            _havoc("mpstr")
            res = z3.BitVec(f"mpstr_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_gen_account_slots":
            obligations.append((
                f"mp_gas_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _MP_SIZE),
                    _any_w(st.regs[2], _MPT_SIZE),
                    _any_r(st.regs[3], _DB_SIZE),
                    _any_r(st.regs[4], _MP_TGT_SIZE),
                    _any_w(st.regs[5], _MPT_SIZE),
                    _any_w(st.regs[6], st.regs[7] * _MPT_NODE_SIZE),
                )),
            ))
            _havoc("mpgas")
            res = z3.BitVec(f"mpgas_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_decode_storage_val":
            obligations.append((
                f"mp_dsv_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[1]), _any_w(st.regs[2], bv64(32)),
                )),
            ))
            _havoc("mpdsv")
            res = z3.BitVec(f"mpdsv_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_decode_account_rlp":
            obligations.append((
                f"mp_dar_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[1]), _any_w(st.regs[2], _MP_ARES_SIZE),
                )),
            ))
            _havoc("mpdar")
            res = z3.BitVec(f"mpdar_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_set_empty_account":
            obligations.append((
                f"mp_sea_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _MP_ARES_SIZE)),
            ))
            _havoc("mpsea")
            return
        if target == "mako_trie_mp_verify_slot_one":
            obligations.append((
                f"mp_vso_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    _any_r(st.regs[2], bv64(32)),
                    _any_w(st.regs[3], bv64(32)),
                    _any_w(st.regs[4], bv64(8)),
                )),
            ))
            _havoc("mpvso")
            res = z3.BitVec(f"mpvso_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_tgt_slot_cnt":
            obligations.append((
                f"mp_tsc_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], _MP_TGT_SIZE)),
            ))
            clobber_caller_saved(st, f"mptsc_{st.steps}")
            res = z3.BitVec(f"mptsc_r_{st.steps}", 64)
            st.path_conds.append(z3.ULE(res, bv64(64)))
            st.regs[0] = res
            return
        if target == "mako_trie_mp_set_slot_off":
            obligations.append((
                f"mp_sso_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _MP_ARES_SIZE)),
            ))
            _havoc("mpsso")
            return
        if target == "mako_trie_mp_verify_account_slots":
            obligations.append((
                f"mp_vas_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MP_SIZE),
                    _any_w(st.regs[1], _MP_SIZE),
                    _any_r(st.regs[2], bv64(32)),
                    _any_r(st.regs[3], _MP_TGT_SIZE),
                    _any_w(st.regs[4], _MP_ARES_SIZE),
                    _any_w(st.regs[5], bv64(0)),
                    _any_w(st.regs[6], bv64(0)),
                )),
            ))
            _havoc("mpvas")
            res = z3.BitVec(f"mpvas_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), z3.Extract(63, 63, res) == z3.BitVecVal(1, 1),
            ))
            st.regs[0] = res
            return
        raise AssertionError(f"Unhandled call target in trie_multiproof_spec: {target}")

    return handler


# ==============================================================================================
# 1. mako_trie_mp_init
# ==============================================================================================
def _init_setup(st: SymState) -> None:
    st.regions.extend([MemRegion("mp", st.regs[0], _MP_SIZE, writable=True)])


def _init_post(e: SymState, st: SymState) -> z3.BoolRef:
    mp = e.regs[0]
    return z3.And(
        load_le(st.mem, mp + bv64(0), 8) == e.regs[1],
        load_le(st.mem, mp + bv64(8), 8) == e.regs[2],
        load_le(st.mem, mp + bv64(16), 8) == bv64(0),
        load_le(st.mem, mp + bv64(24), 8) == e.regs[3],
        load_le(st.mem, mp + bv64(32), 8) == e.regs[4],
        load_le(st.mem, mp + bv64(40), 8) == bv64(0),
        load_le(st.mem, mp + bv64(48), 8) == bv64(0),
        load_le(st.mem, mp + bv64(56), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_init",
    setup=_init_setup,
    postcond=_init_post,
))


# ==============================================================================================
# 2. mako_trie_mp_clear_used
# ==============================================================================================
def _cu_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=False),
        MemRegion("nodes", nodes, nlen * _MP_NODE_SIZE, writable=True),
    ])


def _cu_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(load_le(st.mem, st.regs[0] + bv64(16), 8), _MAX_NODES)


def _cu_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nodes = load_le(e.mem, e.regs[0] + bv64(0), 8)
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.And(
        st.sp == e.stack_top,
        st.regs[1] == nodes,
        st.regs[2] == nlen,
        z3.ULE(st.regs[3], nlen),
        z3.ULE(nlen, _MAX_NODES),
    )


def _cu_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[2] - st.regs[3]


register_spec(ProofSpec(
    name="mako_trie_mp_clear_used",
    setup=_cu_setup,
    precond=_cu_pre,
    loops=(LoopInvariant(
        label=".Lmpcu_loop", havoc_regs=(1, 2, 3, 4, 5),
        invariant=_cu_inv,
        variant=_cu_var,
        havoc_mem=True,
    ),),
))


# ==============================================================================================
# 3. mako_trie_mp_count_used
# ==============================================================================================
def _nu_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=False),
        MemRegion("nodes", nodes, nlen * _MP_NODE_SIZE, writable=False),
    ])


def _nu_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nodes = load_le(e.mem, e.regs[0] + bv64(0), 8)
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.And(
        st.sp == e.stack_top,
        st.regs[1] == nodes,
        st.regs[2] == nlen,
        z3.ULE(st.regs[3], nlen),
        z3.ULE(st.regs[0], st.regs[3]),
        z3.ULE(nlen, _MAX_NODES),
    )


def _nu_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[0], load_le(e.mem, e.regs[0] + bv64(16), 8))


register_spec(ProofSpec(
    name="mako_trie_mp_count_used",
    setup=_nu_setup,
    precond=_cu_pre,
    postcond=_nu_post,
    loops=(LoopInvariant(
        label=".Lmpnu_loop", havoc_regs=(0, 1, 2, 3, 4, 5),
        invariant=_nu_inv,
        variant=_cu_var,
        havoc_mem=False,
    ),),
))


# ==============================================================================================
# 4. mako_trie_mp_find
# ==============================================================================================
def _find_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=False),
        MemRegion("nodes", nodes, nlen * _MP_NODE_SIZE, writable=False),
        MemRegion("hash", st.regs[1], bv64(32), writable=False),
    ])


def _find_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nodes = load_le(e.mem, e.regs[0] + bv64(0), 8)
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.And(
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == nodes,
        st.regs[20] == nlen,
        st.regs[21] == e.regs[1],
        z3.ULE(st.regs[22], nlen),
        z3.ULE(nlen, _MAX_NODES),
    )


def _find_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20] - st.regs[22]


def _find_post(e: SymState, st: SymState) -> z3.BoolRef:
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.Or(z3.ULT(st.regs[0], nlen), st.regs[0] == _ERR_NOT_FOUND)


register_spec(ProofSpec(
    name="mako_trie_mp_find",
    setup=_find_setup,
    precond=_cu_pre,
    postcond=_find_post,
    call_handler=_make_mp_call_handler(6),
    loops=(LoopInvariant(
        label=".Lmpf_loop", havoc_regs=(*range(23), 29, 30),
        invariant=_find_inv,
        variant=_find_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 5. mako_trie_mp_bump_dup
# ==============================================================================================
def _bdup_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("nodes", nodes, cap * _MP_NODE_SIZE, writable=True),
    ])


def _bdup_pre(st: SymState) -> z3.BoolRef:
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    return z3.And(z3.ULE(cap, _MAX_NODES), z3.ULT(st.regs[1], cap))


def _bdup_post(e: SymState, st: SymState) -> z3.BoolRef:
    return st.regs[0] == e.regs[1]


register_spec(ProofSpec(
    name="mako_trie_mp_bump_dup",
    setup=_bdup_setup,
    precond=_bdup_pre,
    postcond=_bdup_post,
))


# ==============================================================================================
# 6. mako_trie_mp_insert
# ==============================================================================================
def _ins_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    arena = load_le(st.mem, st.regs[0] + bv64(24), 8)
    acap = load_le(st.mem, st.regs[0] + bv64(32), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("nodes", nodes, cap * _MP_NODE_SIZE, writable=True),
        MemRegion("arena", arena, acap, writable=True),
        MemRegion("rlp", st.regs[1], st.regs[2], writable=False),
    ])


def _ins_pre(st: SymState) -> z3.BoolRef:
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    acap = load_le(st.mem, st.regs[0] + bv64(32), 8)
    alen = load_le(st.mem, st.regs[0] + bv64(40), 8)
    return z3.And(
        z3.ULE(nlen, cap), z3.ULE(cap, _MAX_NODES),
        z3.ULE(alen, acap), z3.ULE(acap, _MAX_ARENA),
        z3.ULE(st.regs[2], _MAX_ARENA),
    )


def _ins_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULT(st.regs[0], _MAX_NODES),
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
        st.regs[0] == _ERR_FULL,
    )


register_spec(ProofSpec(
    name="mako_trie_mp_insert",
    stack_limit=256,
    setup=_ins_setup,
    precond=_ins_pre,
    postcond=_ins_post,
    call_handler=_make_mp_call_handler(16, preserve_qwords=12),
))


# ==============================================================================================
# 7. mako_trie_mp_add_ref
# ==============================================================================================
def _aref_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("nodes", nodes, cap * _MP_NODE_SIZE, writable=True),
        MemRegion("rlp", st.regs[1], st.regs[2], writable=False),
    ])


def _aref_pre(st: SymState) -> z3.BoolRef:
    cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    return z3.And(
        z3.ULE(nlen, cap), z3.ULE(cap, _MAX_NODES), z3.ULE(st.regs[2], _MAX_ARENA),
    )


def _aref_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULT(st.regs[0], _MAX_NODES),
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_FULL,
    )


register_spec(ProofSpec(
    name="mako_trie_mp_add_ref",
    stack_limit=256,
    setup=_aref_setup,
    precond=_aref_pre,
    postcond=_aref_post,
    call_handler=_make_mp_call_handler(12, preserve_qwords=8),
))


# ==============================================================================================
# 8. mako_trie_mp_from_slices
# ==============================================================================================
def _fs_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("slices", st.regs[1], st.regs[2] * bv64(16), writable=False),
    ])


def _fs_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[2], _MAX_NODES)


def _fs_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
        z3.ULE(e.regs[2], _MAX_NODES),
    )


def _fs_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[21] - st.regs[22]


register_spec(ProofSpec(
    name="mako_trie_mp_from_slices",
    setup=_fs_setup,
    precond=_fs_pre,
    call_handler=_make_mp_call_handler(6),
    loops=(LoopInvariant(
        label=".Lmpfs_loop", havoc_regs=(*range(23), 29, 30),
        invariant=_fs_inv,
        variant=_fs_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 9. mako_trie_mp_to_slices
# ==============================================================================================
def _ts_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=False),
        MemRegion("nodes", nodes, nlen * _MP_NODE_SIZE, writable=False),
        MemRegion("out", st.regs[1], st.regs[2] * bv64(16), writable=True),
    ])


def _ts_pre(st: SymState) -> z3.BoolRef:
    nlen = load_le(st.mem, st.regs[0] + bv64(16), 8)
    return z3.And(z3.ULE(nlen, _MAX_NODES), z3.ULE(st.regs[2], _MAX_NODES))


def _ts_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nodes = load_le(e.mem, e.regs[0] + bv64(0), 8)
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.And(
        st.sp == e.stack_top,
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == nodes,
        st.regs[4] == nlen,
        z3.ULE(nlen, e.regs[2]),
        z3.ULE(st.regs[5], nlen),
        z3.ULE(nlen, _MAX_NODES),
    )


def _ts_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[4] - st.regs[5]


def _ts_post(e: SymState, st: SymState) -> z3.BoolRef:
    nlen = load_le(e.mem, e.regs[0] + bv64(16), 8)
    return z3.If(z3.UGT(nlen, e.regs[2]), st.regs[0] == _ERR_BOUNDS, st.regs[0] == nlen)


register_spec(ProofSpec(
    name="mako_trie_mp_to_slices",
    setup=_ts_setup,
    precond=_ts_pre,
    postcond=_ts_post,
    loops=(LoopInvariant(
        label=".Lmpts_loop", havoc_regs=(3, 4, 5, 6, 7, 8, 9),
        invariant=_ts_inv,
        variant=_ts_var,
        havoc_mem=True,
    ),),
))


# ==============================================================================================
# 10. mako_trie_mp_emit_node
# ==============================================================================================
def _emit_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("mpt", st.regs[1], _MPT_SIZE, writable=True),
        MemRegion("node", st.regs[2], _MPT_NODE_SIZE, writable=False),
    ])


def _emit_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == bv64(1),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_emit_node",
    setup=_emit_setup,
    postcond=_emit_post,
    call_handler=_make_mp_call_handler(6),
))


# ==============================================================================================
# 11. mako_trie_mp_gen_walk
# ==============================================================================================
def _gw_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[1] + bv64(0), 8)
    max_n = load_le(st.mem, st.regs[1] + bv64(8), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("mpt", st.regs[1], _MPT_SIZE, writable=True),
        MemRegion("nibs", st.regs[2], st.regs[3], writable=False),
        MemRegion("mnodes", nodes, max_n * _MPT_NODE_SIZE, writable=False),
    ])


def _gw_pre(st: SymState) -> z3.BoolRef:
    max_n = load_le(st.mem, st.regs[1] + bv64(8), 8)
    return z3.And(z3.ULE(max_n, _MAX_NODES), z3.ULE(st.regs[3], bv64(64)))


def _gw_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nodes = load_le(e.mem, e.regs[1] + bv64(0), 8)
    max_n = load_le(e.mem, e.regs[1] + bv64(8), 8)
    return z3.And(
        *_saved_frame(
            e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28),
            extra_slots=((104, max_n),),
        ),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == nodes,
        z3.ULE(st.regs[27], bv64(65)),
        z3.ULE(st.regs[26], bv64(65) - st.regs[27]),
        z3.ULE(max_n, _MAX_NODES),
        z3.ULE(e.regs[3], bv64(64)),
    )


def _gw_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[27]


def _gw_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULE(st.regs[0], bv64(65)),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_gen_walk",
    stack_limit=256,
    setup=_gw_setup,
    precond=_gw_pre,
    postcond=_gw_post,
    call_handler=_make_mp_call_handler(14, preserve_qwords=14),
    loops=(LoopInvariant(
        label=".Lmpgw_loop", havoc_regs=(*range(31),),
        invariant=_gw_inv,
        variant=_gw_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 12. mako_trie_mp_gen_key
# ==============================================================================================
def _gk_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("mpt", st.regs[1], _MPT_SIZE, writable=True),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
    ])


def _gk_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[3], bv64(1024))


register_spec(ProofSpec(
    name="mako_trie_mp_gen_key",
    stack_limit=288,
    setup=_gk_setup,
    precond=_gk_pre,
    postcond=_gw_post,
    call_handler=_make_mp_call_handler(20, preserve_qwords=8),
))


# ==============================================================================================
# 13. mako_trie_mp_gen_batch
# ==============================================================================================
def _gb_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("mpt", st.regs[1], _MPT_SIZE, writable=True),
        MemRegion("keys", st.regs[2], st.regs[5] * st.regs[3], writable=False),
    ])


def _gb_pre(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[4], bv64(1024)),
        z3.ULE(st.regs[3], bv64(1024)),
        z3.ULE(st.regs[4], st.regs[3]),
        z3.ULE(st.regs[5], _MAX_NODES),
    )


def _gb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[5] - st.regs[24]
    return z3.And(
        *_saved_frame(e, st, 192, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[24], e.regs[5]),
        st.regs[21] == e.regs[2] + done * e.regs[3],
        z3.ULE(e.regs[4], bv64(32)),
        z3.ULE(e.regs[4], e.regs[3]),
        z3.ULE(e.regs[3], bv64(1024)),
        z3.ULE(e.regs[5], _MAX_NODES),
    )


def _gb_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[24]


register_spec(ProofSpec(
    name="mako_trie_mp_gen_batch",
    stack_limit=320,
    setup=_gb_setup,
    precond=_gb_pre,
    call_handler=_make_mp_call_handler(24, preserve_qwords=10),
    loops=(LoopInvariant(
        label=".Lmpgb_loop", havoc_regs=(*range(25), 29, 30),
        invariant=_gb_inv,
        variant=_gb_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 14. mako_trie_mp_fetch_hashed
# ==============================================================================================
def _fh_setup(st: SymState) -> None:
    nodes = load_le(st.mem, st.regs[0] + bv64(0), 8)
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=False),
        MemRegion("nodes", nodes, _MAX_NODES * _MP_NODE_SIZE, writable=True),
        MemRegion("ctx", st.regs[1], _PCTX_SIZE, writable=True),
    ])


def _fh_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == _ERR_NOT_FOUND,
        st.regs[0] == _ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_trie_mp_fetch_hashed",
    setup=_fh_setup,
    postcond=_fh_post,
    call_handler=_make_mp_call_handler(6),
))


# ==============================================================================================
# 15. mako_trie_mp_record_path
# ==============================================================================================
def _rp_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[1] * bv64(16), writable=True),
        MemRegion("ctx", st.regs[3], _PCTX_SIZE, writable=False),
    ])


def _rp_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], _MAX_NODES)


def _rp_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.If(
        e.regs[0] == bv64(0),
        st.regs[0] == bv64(0),
        z3.If(z3.ULT(e.regs[2], e.regs[1]), st.regs[0] == bv64(0), st.regs[0] == _ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_record_path",
    setup=_rp_setup,
    precond=_rp_pre,
    postcond=_rp_post,
))


# ==============================================================================================
# 16. mako_trie_mp_verify_loop
# ==============================================================================================
def _vl_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("ctx", st.regs[1], _PCTX_SIZE, writable=True),
        MemRegion("out_path", st.regs[2], st.regs[3] * bv64(16), writable=True),
        MemRegion("out_pc", st.regs[4], bv64(8), writable=True),
    ])


def _vl_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[3], _MAX_NODES)


def _vl_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(e, st, 640, (19, 20, 21, 22, 23, 24, 25)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[25], bv64(65)),
        z3.ULE(st.regs[24], bv64(65) - st.regs[25]),
        z3.ULE(e.regs[3], _MAX_NODES),
    )


def _vl_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[25]


def _vl_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == bv64(1),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_verify_loop",
    stack_limit=768,
    setup=_vl_setup,
    precond=_vl_pre,
    postcond=_vl_post,
    call_handler=_make_mp_call_handler(80, preserve_qwords=10),
    loops=(LoopInvariant(
        label=".Lmpvl_loop", havoc_regs=(*range(26), 29, 30),
        invariant=_vl_inv,
        variant=_vl_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 17. mako_trie_mp_verify_key
# ==============================================================================================
def _vk_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("root", st.regs[1], bv64(32), writable=False),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("out_val", st.regs[4], st.regs[5], writable=True),
    ])


def _vk_pre(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[3], bv64(1024)), z3.ULE(st.regs[5], _MAX_ARENA))


def _vk_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULE(st.regs[0], e.regs[5]),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_verify_key",
    stack_limit=384,
    setup=_vk_setup,
    precond=_vk_pre,
    postcond=_vk_post,
    call_handler=_make_mp_call_handler(32, preserve_qwords=10),
))


# ==============================================================================================
# 18. mako_trie_mp_extract_single
# ==============================================================================================
def _es_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("root", st.regs[1], bv64(32), writable=False),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("out_proof", st.regs[4], st.regs[5] * bv64(16), writable=True),
    ])


def _es_pre(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[3], bv64(1024)), z3.ULE(st.regs[5], _MAX_NODES))


def _es_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULE(st.regs[0], bv64(65)),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_extract_single",
    stack_limit=384,
    setup=_es_setup,
    precond=_es_pre,
    postcond=_es_post,
    call_handler=_make_mp_call_handler(32, preserve_qwords=10),
))


# ==============================================================================================
# 19. mako_trie_mp_gen_account_slots
# ==============================================================================================
def _gas_setup(st: SymState) -> None:
    scnt = z3.ZeroExt(32, load_le(st.mem, st.regs[4] + bv64(20), 4))
    sptr = load_le(st.mem, st.regs[4] + bv64(24), 8)
    st.regions.extend([
        MemRegion("acct_mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("stor_mp", st.regs[1], _MP_SIZE, writable=True),
        MemRegion("acct_mpt", st.regs[2], _MPT_SIZE, writable=True),
        MemRegion("db", st.regs[3], _DB_SIZE, writable=False),
        MemRegion("tgt", st.regs[4], _MP_TGT_SIZE, writable=False),
        MemRegion("stor_mpt", st.regs[5], _MPT_SIZE, writable=True),
        MemRegion("stor_nodes", st.regs[6], st.regs[7] * _MPT_NODE_SIZE, writable=True),
        MemRegion("slots", sptr, scnt * bv64(32), writable=False),
    ])


def _gas_pre(st: SymState) -> z3.BoolRef:
    scnt = z3.ZeroExt(32, load_le(st.mem, st.regs[4] + bv64(20), 4))
    return z3.And(z3.ULE(scnt, _MAX_SLOTS), z3.ULE(st.regs[7], _MAX_NODES))


def _gas_inv(e: SymState, st: SymState) -> z3.BoolRef:
    scnt = z3.ZeroExt(32, load_le(e.mem, e.regs[4] + bv64(20), 4))
    sptr = load_le(e.mem, e.regs[4] + bv64(24), 8)
    done = scnt - st.regs[27]
    return z3.And(
        *_saved_frame(e, st, 160, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[5],
        z3.ULE(st.regs[27], scnt),
        st.regs[28] == sptr + done * bv64(32),
        z3.ULE(scnt, _MAX_SLOTS),
    )


def _gas_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[27]


def _ok_or_err(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == bv64(0),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_gen_account_slots",
    stack_limit=288,
    setup=_gas_setup,
    precond=_gas_pre,
    postcond=_ok_or_err,
    call_handler=_make_mp_call_handler(20, preserve_qwords=12),
    loops=(LoopInvariant(
        label=".Lmpgas_loop", havoc_regs=(*range(31),),
        invariant=_gas_inv,
        variant=_gas_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 20. mako_trie_mp_gen_state
# ==============================================================================================
def _gs_setup(st: SymState) -> None:
    ampt = load_le(st.mem, st.regs[5] + bv64(0), 8)
    smpt = load_le(st.mem, st.regs[5] + bv64(24), 8)
    snodes = load_le(st.mem, st.regs[5] + bv64(32), 8)
    smax = load_le(st.mem, st.regs[5] + bv64(40), 8)
    st.regions.extend([
        MemRegion("acct_mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("stor_mp", st.regs[1], _MP_SIZE, writable=True),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=True),
        MemRegion("tgts", st.regs[3], st.regs[4] * _MP_TGT_SIZE, writable=False),
        MemRegion("scr", st.regs[5], _SCR_SIZE, writable=False),
        MemRegion("out_root", st.regs[6], bv64(32), writable=True),
        MemRegion("acct_mpt", ampt, _MPT_SIZE, writable=True),
        MemRegion("stor_mpt", smpt, _MPT_SIZE, writable=True),
        MemRegion("stor_nodes", snodes, smax * _MPT_NODE_SIZE, writable=True),
    ])


def _gs_pre(st: SymState) -> z3.BoolRef:
    smax = load_le(st.mem, st.regs[5] + bv64(40), 8)
    return z3.And(z3.ULE(st.regs[4], _MAX_TARGETS), z3.ULE(smax, _MAX_NODES))


def _gs_inv(e: SymState, st: SymState) -> z3.BoolRef:
    ampt = load_le(e.mem, e.regs[5] + bv64(0), 8)
    smpt = load_le(e.mem, e.regs[5] + bv64(24), 8)
    snodes = load_le(e.mem, e.regs[5] + bv64(32), 8)
    smax = load_le(e.mem, e.regs[5] + bv64(40), 8)
    return z3.And(
        *_saved_frame(
            e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28),
            extra_slots=((96, smax),),
        ),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == ampt,
        st.regs[25] == smpt,
        st.regs[26] == snodes,
        z3.ULE(st.regs[27], e.regs[4]),
        z3.ULE(e.regs[4], _MAX_TARGETS),
        z3.ULE(smax, _MAX_NODES),
    )


def _gs_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[23] - st.regs[27]


register_spec(ProofSpec(
    name="mako_trie_mp_gen_state",
    stack_limit=256,
    setup=_gs_setup,
    precond=_gs_pre,
    postcond=_ok_or_err,
    call_handler=_make_mp_call_handler(14, preserve_qwords=13),
    loops=(LoopInvariant(
        label=".Lmpgs_loop", havoc_regs=(*range(31),),
        invariant=_gs_inv,
        variant=_gs_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 21. mako_trie_mp_verify_slot_one
# ==============================================================================================
def _vso_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("stor_mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("shash", st.regs[1], bv64(32), writable=False),
        MemRegion("skey", st.regs[2], bv64(32), writable=False),
        MemRegion("out_val", st.regs[3], bv64(32), writable=True),
        MemRegion("out_ex", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_trie_mp_verify_slot_one",
    stack_limit=288,
    setup=_vso_setup,
    postcond=_ok_or_err,
    call_handler=_make_mp_call_handler(20, preserve_qwords=8),
))


# ==============================================================================================
# 22. mako_trie_mp_verify_account_slots
# ==============================================================================================
def _vas_setup(st: SymState) -> None:
    scnt = z3.ZeroExt(32, load_le(st.mem, st.regs[3] + bv64(20), 4))
    sptr = load_le(st.mem, st.regs[3] + bv64(24), 8)
    st.regions.extend([
        MemRegion("acct_mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("stor_mp", st.regs[1], _MP_SIZE, writable=True),
        MemRegion("sroot", st.regs[2], bv64(32), writable=False),
        MemRegion("tgt", st.regs[3], _MP_TGT_SIZE, writable=False),
        MemRegion("out_acc", st.regs[4], _MP_ARES_SIZE, writable=True),
        MemRegion("out_vals", st.regs[5], scnt * bv64(32), writable=True),
        MemRegion("out_ex", st.regs[6], scnt * bv64(8), writable=True),
        MemRegion("slots", sptr, scnt * bv64(32), writable=False),
    ])


def _vas_pre(st: SymState) -> z3.BoolRef:
    scnt = z3.ZeroExt(32, load_le(st.mem, st.regs[3] + bv64(20), 4))
    return z3.ULE(scnt, _MAX_SLOTS)


def _vas_inv(e: SymState, st: SymState) -> z3.BoolRef:
    scnt = z3.ZeroExt(32, load_le(e.mem, e.regs[3] + bv64(20), 4))
    sptr = load_le(e.mem, e.regs[3] + bv64(24), 8)
    done = scnt - st.regs[27]
    return z3.And(
        *_saved_frame(e, st, 384, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[20] == e.regs[1],
        st.regs[23] == e.regs[4],
        st.regs[26] == scnt,
        z3.ULE(st.regs[27], scnt),
        st.regs[28] == sptr + done * bv64(32),
        st.regs[24] == e.regs[5] + done * bv64(32),
        st.regs[25] == e.regs[6] + done * bv64(8),
        z3.ULE(scnt, _MAX_SLOTS),
    )


def _vas_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[27]


register_spec(ProofSpec(
    name="mako_trie_mp_verify_account_slots",
    stack_limit=512,
    setup=_vas_setup,
    precond=_vas_pre,
    postcond=_ok_or_err,
    call_handler=_make_mp_call_handler(48, preserve_qwords=12),
    loops=(LoopInvariant(
        label=".Lmpvas_slots", havoc_regs=(*range(31),),
        invariant=_vas_inv,
        variant=_vas_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))


# ==============================================================================================
# 23 & 24. mako_trie_mp_tgt_slot_cnt & mako_trie_mp_set_slot_off
# ==============================================================================================
def _tsc_setup(st: SymState) -> None:
    st.regions.extend([MemRegion("tgt", st.regs[0], _MP_TGT_SIZE, writable=False)])


def _tsc_post(e: SymState, st: SymState) -> z3.BoolRef:
    return st.regs[0] == z3.ZeroExt(32, load_le(e.mem, e.regs[0] + bv64(20), 4))


register_spec(ProofSpec(
    name="mako_trie_mp_tgt_slot_cnt",
    setup=_tsc_setup,
    postcond=_tsc_post,
))


def _sso_setup(st: SymState) -> None:
    st.regions.extend([MemRegion("acc", st.regs[0], _MP_ARES_SIZE, writable=True)])


def _sso_post(e: SymState, st: SymState) -> z3.BoolRef:
    return load_le(st.mem, e.regs[0] + bv64(144), 8) == e.regs[1]


register_spec(ProofSpec(
    name="mako_trie_mp_set_slot_off",
    setup=_sso_setup,
    postcond=_sso_post,
))


# ==============================================================================================
# 25. mako_trie_mp_verify_state
# ==============================================================================================
def _vst_setup(st: SymState) -> None:
    max_total = st.regs[4] * bv64(64)
    st.regions.extend([
        MemRegion("acct_mp", st.regs[0], _MP_SIZE, writable=True),
        MemRegion("stor_mp", st.regs[1], _MP_SIZE, writable=True),
        MemRegion("sroot", st.regs[2], bv64(32), writable=False),
        MemRegion("tgts", st.regs[3], st.regs[4] * _MP_TGT_SIZE, writable=False),
        MemRegion("out_accs", st.regs[5], st.regs[4] * _MP_ARES_SIZE, writable=True),
        MemRegion("out_vals", st.regs[6], max_total * bv64(32), writable=True),
        MemRegion("out_ex", st.regs[7], max_total * bv64(8), writable=True),
    ])


def _vst_pre(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[4], bv64(1024))


def _vst_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(
            e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28),
            extra_slots=((96, e.regs[7]),),
        ),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        st.regs[25] == e.regs[6],
        z3.ULE(st.regs[26], e.regs[4]),
        z3.ULE(st.regs[27], st.regs[26] * bv64(64)),
        z3.ULE(e.regs[4], bv64(1024)),
    )


def _vst_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[23] - st.regs[26]


def _vst_post(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.ULE(st.regs[0], e.regs[4] * bv64(64)),
        z3.Extract(63, 63, st.regs[0]) == z3.BitVecVal(1, 1),
    )


register_spec(ProofSpec(
    name="mako_trie_mp_verify_state",
    stack_limit=256,
    setup=_vst_setup,
    precond=_vst_pre,
    postcond=_vst_post,
    call_handler=_make_mp_call_handler(14, preserve_qwords=13),
    loops=(LoopInvariant(
        label=".Lmpvst_loop", havoc_regs=(*range(31),),
        invariant=_vst_inv,
        variant=_vst_var,
        havoc_mem=True, havoc_sp=True,
    ),),
))
