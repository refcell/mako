"""100% formal machine-code proofs for src/testing/sim/nitro_zk_agg_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_FULL = bv64(-14)
_MAKO_ERR_CRYPTO = bv64(-15)

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)
_E_BASE = bv64(0x4004_0000)
_F_BASE = bv64(0x4005_0000)

AGGD_RANGE_GAPS = 64
AGGD_UNHEALTHY_ACCEPTS = 72
AGGD_ANCHOR_REGRESS = 80
AGGD_DIGEST = 88


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...],
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _agg_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    s = st.steps
    if target in ("mako_bytes_zero", "mako_bytes_copy"):
        dst = st.regs[0]
        if target == "mako_bytes_zero":
            n = st.regs[1]
            if z3.is_bv_value(n):
                check_mem_access(st, dst, n.as_long(), True, obligations, f"bz_{s}")
        else:
            src = st.regs[1]
            n = st.regs[2]
            if z3.is_bv_value(n):
                check_mem_access(st, dst, n.as_long(), True, obligations, f"bc_d_{s}")
                check_mem_access(st, src, n.as_long(), False, obligations, f"bc_s_{s}")
        clobber_caller_saved(st, f"mb_{s}")
        return
    if target == "mako_sim_agg_init":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"ai_{s}")
        clobber_caller_saved(st, f"ai_{s}")
        return
    if target == "mako_sim_agg_mix":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"am_{s}")
        clobber_caller_saved(st, f"am_{s}")
        return
    if target == "mako_sim_agg_seed_b32":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"sb_{s}")
        clobber_caller_saved(st, f"sb_{s}")
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ps_{s}")
        clobber_caller_saved(st, f"ps_{s}")
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pn_{s}")
        clobber_caller_saved(st, f"pn_{s}")
        return
    if target == "mako_adm_dispatch":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ad0_{s}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"ad3_{s}")
        out_r = st.regs[3]
        clobber_caller_saved(st, f"ad_{s}")
        r = z3.BitVec(f"ad_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, out_r, z3.BitVec(f"ad_run_{s}", 64), 8)
        st.regs[0] = r
        return
    if target == "mako_adm_encode_rpc_response":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"ae0_{s}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"ae5_{s}")
        clobber_caller_saved(st, f"ae_{s}")
        r = z3.BitVec(f"ae_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == bv64(-4)))
        st.regs[0] = r
        return
    if target == "mako_nitro_vsock_next_chunk":
        clobber_caller_saved(st, f"nvc_{s}")
        return
    if target == "mako_nitro_frame_encode_req":
        check_mem_access(st, st.regs[0], 80, True, obligations, f"nfe0_{s}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"nfe3_{s}")
        clobber_caller_saved(st, f"nfe_{s}")
        return
    if target == "mako_nitro_frame_decode_resp":
        check_mem_access(st, st.regs[0], 44, False, obligations, f"nfd0_{s}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"nfd2_{s}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"nfd3_{s}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"nfd4_{s}")
        clobber_caller_saved(st, f"nfd_{s}")
        return
    if target == "mako_nitro_pool_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"npi0_{s}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"npi1_{s}")
        clobber_caller_saved(st, f"npi_{s}")
        r = z3.BitVec(f"npi_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_nitro_pool_set_pending_hash":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"npp0_{s}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"npp1_{s}")
        clobber_caller_saved(st, f"npp_{s}")
        r = z3.BitVec(f"npp_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_nitro_pool_check_health":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"nch_{s}")
        clobber_caller_saved(st, f"nch_{s}")
        return
    if target == "mako_nitro_pool_acquire":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"na0_{s}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"na3_{s}")
        out_i = st.regs[3]
        clobber_caller_saved(st, f"na_{s}")
        r = z3.BitVec(f"na_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_FULL, r == _MAKO_ERR_NOT_FOUND)
        )
        st.mem = store_le(st.mem, out_i, z3.BitVec(f"na_idx_{s}", 64), 8)
        st.regs[0] = r
        return
    if target == "mako_nitro_pool_release":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"nr0_{s}")
        clobber_caller_saved(st, f"nr_{s}")
        r = z3.BitVec(f"nr_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_sim_agg_build_ranges":
        check_mem_access(st, st.regs[0], 512, True, obligations, f"br0_{s}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"br1_{s}")
        check_mem_access(st, st.regs[2], 64, True, obligations, f"br2_{s}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"br3_{s}")
        clobber_caller_saved(st, f"br_{s}")
        return
    if target == "mako_sim_agg_build_l1_hdrs":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"bl0_{s}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"bl1_{s}")
        clobber_caller_saved(st, f"bl_{s}")
        return
    if target == "mako_sim_agg_check_witness":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"cw0_{s}")
        clobber_caller_saved(st, f"cw_{s}")
        r = z3.BitVec(f"cw_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_zkagg_verify_continuity":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"vc0_{s}")
        clobber_caller_saved(st, f"vc_{s}")
        return
    if target == "mako_zkagg_verify_all_l1_heads":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"vl0_{s}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"vl2_{s}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"vl4_{s}")
        clobber_caller_saved(st, f"vl_{s}")
        return
    if target == "mako_zkagg_concat_roots":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cr0_{s}")
        check_mem_access(st, st.regs[2], 512, False, obligations, f"cr2_{s}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"cr4_{s}")
        clobber_caller_saved(st, f"cr_{s}")
        return
    if target == "mako_zkagg_vkey_to_b256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"vk0_{s}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"vk1_{s}")
        clobber_caller_saved(st, f"vk_{s}")
        return
    if target == "mako_zkagg_commit_digest":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"cd0_{s}")
        check_mem_access(st, st.regs[1], 320, True, obligations, f"cd1_{s}")
        check_mem_access(st, st.regs[3], 256, False, obligations, f"cd3_{s}")
        clobber_caller_saved(st, f"cd_{s}")
        return
    if target == "mako_mpt_store_init":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"si0_{s}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"si1_{s}")
        check_mem_access(st, st.regs[3], 128, True, obligations, f"si3_{s}")
        clobber_caller_saved(st, f"si_{s}")
        return
    if target == "mako_zkagg_witness_collect":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"wc0_{s}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"wc1_{s}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"wc2_{s}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"wc4_{s}")
        clobber_caller_saved(st, f"wc_{s}")
        return
    if target == "mako_sim_agg_commit_batch":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"cb0_{s}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cb1_{s}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"cb2_{s}")
        check_mem_access(st, st.regs[4], 32, True, obligations, f"cb4_{s}")
        clobber_caller_saved(st, f"cb_{s}")
        r = z3.BitVec(f"cb_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_pcc_force_defaults":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"pfd_{s}")
        clobber_caller_saved(st, f"pfd_{s}")
        return
    if target == "mako_pcc_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ph0_{s}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"ph1_{s}")
        clobber_caller_saved(st, f"ph_{s}")
        r = z3.BitVec(f"ph_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_anc_cache_store":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"acs0_{s}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"acs2_{s}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"acs3_{s}")
        check_mem_access(st, st.regs[4], 20, False, obligations, f"acs4_{s}")
        clobber_caller_saved(st, f"acs_{s}")
        return
    if target == "mako_anc_cache_lookup":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"acl0_{s}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"acl2_{s}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"acl3_{s}")
        check_mem_access(st, st.regs[4], 20, True, obligations, f"acl4_{s}")
        clobber_caller_saved(st, f"acl_{s}")
        return
    if target == "mako_anc_eval_step":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"aes_{s}")
        clobber_caller_saved(st, f"aes_{s}")
        return
    if target == "mako_anc_record_tx_result":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"atr_{s}")
        clobber_caller_saved(st, f"atr_{s}")
        return
    if target == "mako_arep_record_action":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ara_{s}")
        clobber_caller_saved(st, f"ara_{s}")
        r = z3.BitVec(f"ara_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_sim_agg_step_admin":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"sa0_{s}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"sa1_{s}")
        clobber_caller_saved(st, f"sa_{s}")
        r = z3.BitVec(f"sa_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == bv64(1), r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_sim_agg_check_vsock":
        clobber_caller_saved(st, f"cv_{s}")
        r = z3.BitVec(f"cv_r_{s}", 64)
        st.path_conds.append(z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target == "mako_sim_agg_step_nitro":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"sn0_{s}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"sn1_{s}")
        clobber_caller_saved(st, f"sn_{s}")
        r = z3.BitVec(f"sn_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == _MAKO_ERR_CRYPTO)
        )
        st.regs[0] = r
        return
    if target == "mako_sim_agg_step_zkagg":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"sz0_{s}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sz1_{s}")
        check_mem_access(st, st.regs[5], 32, True, obligations, f"sz5_{s}")
        clobber_caller_saved(st, f"sz_{s}")
        r = z3.BitVec(f"sz_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == _MAKO_ERR_CRYPTO)
        )
        st.regs[0] = r
        return
    if target == "mako_sim_agg_step_anchor":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"snc0_{s}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"snc1_{s}")
        check_mem_access(st, st.regs[2], 64, True, obligations, f"snc2_{s}")
        clobber_caller_saved(st, f"snc_{s}")
        r = z3.BitVec(f"snc_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == _MAKO_ERR_CRYPTO)
        )
        st.regs[0] = r
        return
    if target == "mako_sim_agg_step_epoch":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"se0_{s}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"se1_{s}")
        check_mem_access(st, st.regs[2], 64, True, obligations, f"se2_{s}")
        check_mem_access(st, st.regs[3], 128, True, obligations, f"se3_{s}")
        check_mem_access(st, st.regs[4], 64, True, obligations, f"se4_{s}")
        check_mem_access(st, st.regs[5], 32, False, obligations, f"se5_{s}")
        clobber_caller_saved(st, f"se_{s}")
        r = z3.BitVec(f"se_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == _MAKO_ERR_CRYPTO)
        )
        st.regs[0] = r
        return
    if target == "mako_sim_agg_run":
        check_mem_access(st, st.regs[2], 128, True, obligations, f"ar2_{s}")
        clobber_caller_saved(st, f"ar_{s}")
        r = z3.BitVec(f"ar_r_{s}", 64)
        st.path_conds.append(
            z3.Or(r == _MAKO_OK, r == _MAKO_ERR_INVALID, r == _MAKO_ERR_CRYPTO)
        )
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected target {target}")


# --- 1. mako_sim_agg_init ---

def _setup_init(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_init",
    setup=_setup_init,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _A_BASE + bv64(0), 8) == e.regs[1],
        load_le(r.mem, _A_BASE + bv64(AGGD_RANGE_GAPS), 8) == bv64(0),
        load_le(r.mem, _A_BASE + bv64(AGGD_UNHEALTHY_ACCEPTS), 8) == bv64(0),
        load_le(r.mem, _A_BASE + bv64(AGGD_ANCHOR_REGRESS), 8) == bv64(0),
    ),
))


# --- 2. mako_sim_agg_mix ---

register_spec(ProofSpec(
    name="mako_sim_agg_mix",
    setup=_setup_init,
))


# --- 3. mako_sim_agg_seed_b32 ---

def _setup_seed32(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_seed_b32",
    setup=_setup_seed32,
    postcond=lambda e, r: load_le(r.mem, _A_BASE, 8) == (e.regs[1] | bv64(1)),
))


# --- 4. mako_sim_agg_step_admin ---

def _setup_step_admin(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("adm", _B_BASE, bv64(64), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_step_admin",
    stack_limit=512,
    setup=_setup_step_admin,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == bv64(1), r.regs[0] == _MAKO_ERR_INVALID,
    ),
))


# --- 5. mako_sim_agg_check_vsock ---

register_spec(ProofSpec(
    name="mako_sim_agg_check_vsock",
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 6. mako_sim_agg_step_nitro ---

def _setup_step_nitro(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("pool", _B_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("encs", _C_BASE, bv64(256), writable=True))
    st.mem = store_le(st.mem, _B_BASE, _C_BASE, 8)


register_spec(ProofSpec(
    name="mako_sim_agg_step_nitro",
    setup=_setup_step_nitro,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 7a. mako_sim_agg_build_l1_hdrs ---

def _setup_build_l1(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("hdrs", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("roots", _B_BASE, bv64(64), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_build_l1_hdrs",
    setup=_setup_build_l1,
    call_handler=_agg_call,
))


# --- 8a. mako_sim_agg_check_witness ---

def _setup_check_wit(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("commit", _A_BASE, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_sim_agg_check_witness",
    stack_limit=512,
    setup=_setup_check_wit,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 7. mako_sim_agg_build_ranges ---

def _setup_build_ranges(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[3] = _D_BASE
    st.regions.append(MemRegion("ranges", _A_BASE, bv64(512), writable=True))
    st.regions.append(MemRegion("hdrs", _B_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("roots", _C_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("cfg", _D_BASE, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_sim_agg_build_ranges",
    setup=_setup_build_ranges,
    call_handler=_agg_call,
))


# --- 8. mako_sim_agg_commit_batch ---

def _setup_commit_batch(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[4] = _D_BASE
    st.regions.append(MemRegion("ranges", _A_BASE, bv64(512), writable=False))
    st.regions.append(MemRegion("hdrs", _B_BASE, bv64(128), writable=False))
    st.regions.append(MemRegion("cfg", _C_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("out", _D_BASE, bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_commit_batch",
    stack_limit=1280,
    setup=_setup_commit_batch,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 9. mako_sim_agg_step_zkagg ---

def _setup_step_zkagg(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[5] = _C_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("cfg", _B_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("out", _C_BASE, bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_step_zkagg",
    stack_limit=1024,
    setup=_setup_step_zkagg,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 10. mako_sim_agg_step_anchor ---

def _setup_step_anchor(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("cache", _B_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("rep", _C_BASE, bv64(64), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_step_anchor",
    setup=_setup_step_anchor,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 11. mako_sim_agg_step_epoch ---

def _setup_step_epoch(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[3] = _D_BASE
    st.regs[4] = _E_BASE
    st.regs[5] = _F_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("pool", _B_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("adm", _C_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("cache", _D_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("rep", _E_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("cfg", _F_BASE, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_sim_agg_step_epoch",
    setup=_setup_step_epoch,
    call_handler=_agg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 12. mako_sim_agg_run ---

def _setup_agg_run(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regions.append(MemRegion("out_st", _A_BASE, bv64(128), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_run",
    stack_limit=1280,
    setup=_setup_agg_run,
    call_handler=_agg_call,
    loops=[
        LoopInvariant(
            label=".Lsar_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 992, (19, 20, 21, 22)),
                st.regs[20] == _A_BASE,
                z3.UGE(st.regs[21], bv64(1)),
                z3.ULE(st.regs[21], bv64(64)),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ],
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == _MAKO_OK,
            r.regs[0] == _MAKO_ERR_INVALID,
            r.regs[0] == _MAKO_ERR_CRYPTO,
        ),
        z3.Implies(
            r.regs[0] == _MAKO_OK,
            z3.And(
                load_le(r.mem, _A_BASE + bv64(AGGD_RANGE_GAPS), 8) == bv64(0),
                load_le(r.mem, _A_BASE + bv64(AGGD_UNHEALTHY_ACCEPTS), 8) == bv64(0),
                load_le(r.mem, _A_BASE + bv64(AGGD_ANCHOR_REGRESS), 8) == bv64(0),
            ),
        ),
    ),
))


# --- 13. mako_sim_agg_swarm ---

def _setup_agg_swarm(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regions.append(MemRegion("out_dig", _A_BASE, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_sim_agg_swarm",
    setup=_setup_agg_swarm,
    call_handler=_agg_call,
    loops=[
        LoopInvariant(
            label=".Lsasw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 192, (19, 20, 21, 22)),
                st.regs[21] == _A_BASE,
                z3.ULE(st.regs[20], bv64(1024)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 19, 20, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ],
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))
