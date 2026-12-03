"""100% formal machine-code proofs for src/proof/host/blob_hint.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_HINT_PFX = 0x20626F6C622D316C  # "l1-blob " little-endian


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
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


def _blob_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_sha256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_shao_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bh_shai_0x{st.pc:x}")
        out_p = st.regs[0]
        for j in range(4):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"sha_{st.steps}_{j}", 64), 8)
        clobber_caller_saved(st, f"sha_{st.steps}")
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_keco_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 80, False, obligations, f"bh_keci_0x{st.pc:x}")
        out_p = st.regs[0]
        for j in range(4):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"kec_{st.steps}_{j}", 64), 8)
        clobber_caller_saved(st, f"kec_{st.steps}")
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_pko_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bh_pki_0x{st.pc:x}")
        out_p, ktype = st.regs[0], st.regs[2]
        for j in range(4):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"pk_{st.steps}_{j}", 64), 8)
        st.mem = st.mem.store(out_p, z3.Extract(7, 0, ktype), 1)
        clobber_caller_saved(st, f"pke_{st.steps}")
        return
    if target == "mako_blob_versioned_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_vho_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bh_vhi_0x{st.pc:x}")
        out_p = st.regs[0]
        for j in range(4):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"vh_{st.steps}_{j}", 64), 8)
        st.mem = st.mem.store(out_p, z3.BitVecVal(1, 8), 1)
        clobber_caller_saved(st, f"vh_{st.steps}")
        return
    if target == "mako_blob_field_key":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_fko_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bh_fkc_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bh_fkz_0x{st.pc:x}")
        out_p = st.regs[0]
        for j in range(4):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"fk_{st.steps}_{j}", 64), 8)
        st.mem = st.mem.store(out_p, z3.BitVecVal(5, 8), 1)
        clobber_caller_saved(st, f"fk_{st.steps}")
        return
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"bh_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bh_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        return
    if target == "mako_hex_encode":
        check_mem_access(st, st.regs[0], 80, True, obligations, f"bh_heo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, False, obligations, f"bh_hei_0x{st.pc:x}")
        clobber_caller_saved(st, f"he_{st.steps}")
        return
    if target == "mako_hex_decode":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"bh_hdo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 80, False, obligations, f"bh_hdi_0x{st.pc:x}")
        out_p = st.regs[0]
        for j in range(5):
            st.mem = st.mem.store(out_p + bv64(j * 8), z3.BitVec(f"hd_{st.steps}_{j}", 64), 8)
        clobber_caller_saved(st, f"hd_{st.steps}")
        return
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"bh_ps_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bh_pk_0x{st.pc:x}")
        vlen = st.regs[3]
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"bh_pv_len_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(vlen == bv64(32), vlen == bv64(48))),
        ))
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bh_pv_0x{st.pc:x}")
        clobber_caller_saved(st, f"put_{st.steps}")
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"bh_gs_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bh_gk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"bh_gp_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"bh_gl_0x{st.pc:x}")
        vp, vl = st.regs[2], st.regs[3]
        st.mem = st.mem.store(vp, bv64(0x6000_0000), 8)
        st.mem = st.mem.store(vl, z3.BitVec(f"gl_{st.steps}", 64), 8)
        clobber_caller_saved(st, f"get_{st.steps}")
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bh_cpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bh_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_vhash(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(32), True))
    st.regions.append(MemRegion("comm", st.regs[1], bv64(48), False))


register_spec(ProofSpec(
    name="mako_blob_versioned_hash",
    setup=_setup_vhash,
    call_handler=_blob_call,
    postcond=lambda e, st: load_le(st.mem, e.regs[0], 1) == z3.BitVecVal(1, 8),
))


def _setup_verify_vh(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regions.append(MemRegion("comm", st.regs[0], bv64(48), False))
    st.regions.append(MemRegion("exp", st.regs[1], bv64(32), False))


register_spec(ProofSpec(
    name="mako_blob_verify_versioned_hash",
    setup=_setup_verify_vh,
    call_handler=_blob_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(-1)),
))


def _setup_henc(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(88), True))
    st.regions.append(MemRegion("vhash", st.regs[1], bv64(32), False))


register_spec(ProofSpec(
    name="mako_blob_hint_encode",
    setup=_setup_henc,
    call_handler=_blob_call,
    postcond=lambda e, st: z3.And(
        st.regs[0] == bv64(88),
        load_le(st.mem, e.regs[0], 8) == bv64(_HINT_PFX),
    ),
))


def _setup_hdec(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[2] = bv64(0x2000_0000)
    st.regs[3] = bv64(0x3000_0000)
    st.regions.append(MemRegion("hint", st.regs[0], bv64(88), False))
    st.regions.append(MemRegion("vhash", st.regs[2], bv64(32), True))
    st.regions.append(MemRegion("ts", st.regs[3], bv64(8), True))


register_spec(ProofSpec(
    name="mako_blob_hint_decode",
    setup=_setup_hdec,
    call_handler=_blob_call,
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(-1)),
        z3.Implies(e.regs[1] != bv64(88), st.regs[0] == bv64(-1)),
        z3.Implies(load_le(e.mem, e.regs[0], 8) != bv64(_HINT_PFX), st.regs[0] == bv64(-1)),
    ),
))


def _setup_fkey(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(32), True))
    st.regions.append(MemRegion("comm", st.regs[1], bv64(48), False))
    st.regions.append(MemRegion("z", st.regs[2], bv64(32), False))


register_spec(ProofSpec(
    name="mako_blob_field_key",
    setup=_setup_fkey,
    call_handler=_blob_call,
    postcond=lambda e, st: load_le(st.mem, e.regs[0], 1) == z3.BitVecVal(5, 8),
))


def _setup_seed_c(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regions.append(MemRegion("store", st.regs[0], bv64(48), True))
    st.regions.append(MemRegion("comm", st.regs[1], bv64(48), False))
    st.regions.append(MemRegion("vhash", st.regs[2], bv64(32), True))


register_spec(ProofSpec(
    name="mako_blob_host_seed_commitment",
    setup=_setup_seed_c,
    call_handler=_blob_call,
    postcond=lambda e, st: load_le(st.mem, e.regs[2], 1) == z3.BitVecVal(1, 8),
))


def _setup_seed_el(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regs[3] = bv64(0x4000_0000)
    st.regions.append(MemRegion("store", st.regs[0], bv64(48), True))
    st.regions.append(MemRegion("comm", st.regs[1], bv64(48), False))
    st.regions.append(MemRegion("zpts", st.regs[2], bv64(4096 * 32), False))
    st.regions.append(MemRegion("fe", st.regs[3], bv64(4096 * 32), False))


register_spec(ProofSpec(
    name="mako_blob_host_seed_elements",
    setup=_setup_seed_el,
    call_handler=_blob_call,
    loops=(
        LoopInvariant(
            label=".Lbse_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24)),
                z3.ULE(e.regs[4], bv64(4096)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[4]),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 8, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Implies(z3.UGT(e.regs[4], bv64(4096)), st.regs[0] == bv64(-1)),
))


def _setup_reconstruct(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regs[3] = bv64(0x4000_0000)
    st.regions.append(MemRegion("store", st.regs[0], bv64(48), False))
    st.regions.append(MemRegion("comm", st.regs[1], bv64(48), False))
    st.regions.append(MemRegion("zpts", st.regs[2], bv64(4096 * 32), False))
    st.regions.append(MemRegion("out", st.regs[3], bv64(4096 * 32), True))
    st.regions.append(MemRegion("val_arena", bv64(0x6000_0000), bv64(32), False))


register_spec(ProofSpec(
    name="mako_blob_client_reconstruct",
    setup=_setup_reconstruct,
    call_handler=_blob_call,
    loops=(
        LoopInvariant(
            label=".Lbcr_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
                z3.ULE(e.regs[4], bv64(4096)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[4]),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 8, 9, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Implies(z3.UGT(e.regs[4], bv64(4096)), st.regs[0] == bv64(-1)),
))
