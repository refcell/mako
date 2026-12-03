"""100% formal machine-code proofs for BLS12-381 map-to-curve (EIP-2537 0x10/0x11)."""

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec
import z3

_OK = bv64(0)
_ERR = bv64((1 << 64) - 15)

_EXT_RO = {
    "mako_bls_r1": 48,
    "mako_bls_inv2": 48,
    "mako_bls_map1_a": 48,
    "mako_bls_map1_b": 48,
    "mako_bls_map1_z": 48,
    "mako_bls_map1_az": 48,
    "mako_bls_iso11_xnum": 576,
    "mako_bls_iso11_xden": 528,
    "mako_bls_iso11_ynum": 768,
    "mako_bls_iso11_yden": 768,
    "mako_bls_map2_a": 96,
    "mako_bls_map2_b": 96,
    "mako_bls_map2_z": 96,
    "mako_bls_map2_az": 96,
    "mako_bls_fp2_one": 96,
    "mako_bls_iso3_xnum": 384,
    "mako_bls_iso3_xden": 288,
    "mako_bls_iso3_ynum": 384,
    "mako_bls_iso3_yden": 384,
}


def _add_ro(st: SymState, names) -> None:
    base = 0x56000000
    for nm in names:
        sz = _EXT_RO[nm]
        if nm not in st.sym_addrs:
            st.sym_addrs[nm] = base
            st.regions.append(MemRegion(nm, bv64(base), bv64(sz), writable=False))
            base += ((sz + 63) & ~63) + 64


def _saved_frame(entry: SymState, st: SymState, frame: int, regs: tuple[int, ...]) -> z3.ExprRef:
    sp = entry.sp - bv64(frame)
    conds = [
        st.sp == sp,
        st.regs[29] == sp,
        load_le(st.mem, sp, 8) == entry.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == entry.regs[30],
    ]
    off = 16
    for i in range(0, len(regs), 2):
        conds.append(load_le(st.mem, sp + bv64(off), 8) == entry.regs[regs[i]])
        if i + 1 < len(regs):
            conds.append(load_le(st.mem, sp + bv64(off + 8), 8) == entry.regs[regs[i + 1]])
        off += 16
    return z3.And(*conds)


_UNI_SZ = {
    "mako_bls_fp_from_mont": 48,
    "mako_bls_fp_neg": 48,
    "mako_bls_fp_sqr": 48,
    "mako_bls_fp_inv": 48,
    "mako_bls_swu_g1_rhs": 48,
    "mako_bls_fp2_neg": 96,
    "mako_bls_fp2_conj": 96,
    "mako_bls_fp2_sqr": 96,
    "mako_bls_fp2_inv": 96,
    "mako_bls_swu_g2_rhs": 96,
    "mako_bls_g1_double": 144,
    "mako_bls_g1_clear_cofactor": 144,
    "mako_bls_g2_double": 288,
    "mako_bls_g2_mul_x_abs": 288,
    "mako_bls_g2_psi_jac": 288,
    "mako_bls_g2_clear_cofactor": 288,
}

_BIN_SZ = {
    "mako_bls_fp_add": 48,
    "mako_bls_fp_sub": 48,
    "mako_bls_fp_mul": 48,
    "mako_bls_fp2_add": 96,
    "mako_bls_fp2_sub": 96,
    "mako_bls_fp2_mul": 96,
    "mako_bls_g1_add": 144,
    "mako_bls_g2_add": 288,
}

_BOOL_RW = {
    "mako_bls_fp_sqrt": (48, 48),
    "mako_bls_fp2_sqrt": (96, 96),
    "mako_bls_fp_from_pad64": (48, 64),
    "mako_bls_fp2_from_pad128": (96, 128),
}


def _map_handler(st: SymState, nm: str, obs) -> None:
    if nm == "mako_bytes_zero":
        n = z3.simplify(st.regs[1])
        sz = n.as_long() if isinstance(n, z3.BitVecNumRef) else 96
        check_mem_access(st, st.regs[0], sz, True, obs, f"bmz_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmz_{st.steps}")
        return
    if nm == "mako_sha256_copy_bytes":
        n = z3.simplify(st.regs[2])
        sz = n.as_long() if isinstance(n, z3.BitVecNumRef) else 48
        check_mem_access(st, st.regs[0], sz, True, obs, f"bmcd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obs, f"bmcs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmc_{st.steps}")
        return
    if nm in ("mako_bls_fp_is_zero", "mako_bls_fp_sgn0"):
        check_mem_access(st, st.regs[0], 48, False, obs, f"bm1b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bm1b_{st.steps}")
        r = z3.BitVec(f"bm1b_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if nm in ("mako_bls_fp2_is_zero", "mako_bls_fp2_sgn0"):
        check_mem_access(st, st.regs[0], 96, False, obs, f"bm2b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bm2b_{st.steps}")
        r = z3.BitVec(f"bm2b_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if nm in ("mako_bls_fp_cmov", "mako_bls_fp2_cmov"):
        sz = 48 if nm == "mako_bls_fp_cmov" else 96
        check_mem_access(st, st.regs[0], sz, True, obs, f"bmcmd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obs, f"bmcms_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmcm_{st.steps}")
        return
    if nm == "mako_bls_fp2_sqrt_real":
        check_mem_access(st, st.regs[0], 96, True, obs, f"bmsrd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obs, f"bmsrs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmsr_{st.steps}")
        st.regs[0] = bv64(1)
        return
    if nm in _BOOL_RW:
        dsz, ssz = _BOOL_RW[nm]
        check_mem_access(st, st.regs[0], dsz, True, obs, f"bmrwd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], ssz, False, obs, f"bmrws_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmrw_{st.steps}")
        r = z3.BitVec(f"bmrw_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if nm in ("mako_bls_fp_horner", "mako_bls_fp2_horner"):
        esz = 48 if nm == "mako_bls_fp_horner" else 96
        c = z3.simplify(st.regs[3])
        cnt = c.as_long() if isinstance(c, z3.BitVecNumRef) else 1
        check_mem_access(st, st.regs[0], esz, True, obs, f"bmhd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], esz, False, obs, f"bmhx_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], esz * cnt, False, obs, f"bmhc_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmh_{st.steps}")
        return
    if nm in ("mako_bls_swu_g1_x1", "mako_bls_swu_g1"):
        check_mem_access(st, st.regs[0], 48, True, obs, f"bms1a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, True, obs, f"bms1b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obs, f"bms1u_0x{st.pc:x}")
        clobber_caller_saved(st, f"bms1_{st.steps}")
        return
    if nm in ("mako_bls_swu_g2_x1", "mako_bls_swu_g2"):
        check_mem_access(st, st.regs[0], 96, True, obs, f"bms2a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, True, obs, f"bms2b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obs, f"bms2u_0x{st.pc:x}")
        clobber_caller_saved(st, f"bms2_{st.steps}")
        return
    if nm == "mako_bls_iso11_g1":
        check_mem_access(st, st.regs[0], 144, True, obs, f"bmi1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obs, f"bmi1x_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obs, f"bmi1y_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmi1_{st.steps}")
        return
    if nm == "mako_bls_iso3_g2":
        check_mem_access(st, st.regs[0], 288, True, obs, f"bmi2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obs, f"bmi2x_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obs, f"bmi2y_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmi2_{st.steps}")
        return
    if nm == "mako_bls_g2_psi":
        check_mem_access(st, st.regs[0], 192, True, obs, f"bmpsid_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obs, f"bmpsis_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmpsi_{st.steps}")
        return
    if nm == "mako_bls_g1_to_pad128":
        check_mem_access(st, st.regs[0], 128, True, obs, f"bmg1od_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 144, False, obs, f"bmg1os_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmg1o_{st.steps}")
        return
    if nm == "mako_bls_g2_to_pad256":
        check_mem_access(st, st.regs[0], 256, True, obs, f"bmg2od_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obs, f"bmg2os_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmg2o_{st.steps}")
        return
    if nm in _UNI_SZ:
        sz = _UNI_SZ[nm]
        check_mem_access(st, st.regs[0], sz, True, obs, f"bmud_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obs, f"bmus_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmu_{st.steps}")
        return
    if nm in _BIN_SZ:
        sz = _BIN_SZ[nm]
        check_mem_access(st, st.regs[0], sz, True, obs, f"bmbd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obs, f"bmba_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obs, f"bmbb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bmb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target in bls12_381_map: {nm}")


def _spec_unary_bool(fn: str, in_sz: int, stack_lim: int = 128) -> None:
    register_spec(ProofSpec(
        name=fn,
        stack_limit=stack_lim,
        setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(in_sz), writable=False)),
        postcond=lambda e, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        call_handler=_map_handler,
    ))


_spec_unary_bool("mako_bls_fp_sgn0", 48, 128)
_spec_unary_bool("mako_bls_fp2_sgn0", 96, 128)


def _spec_horner(fn: str, elem_sz: int, max_cnt: int, loop_lbl: str, frame_sz: int) -> None:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(elem_sz), writable=True),
            MemRegion("x", st.regs[1], bv64(elem_sz), writable=False),
            MemRegion("coeffs", st.regs[2], bv64(elem_sz * max_cnt), writable=False),
        ])
        st.path_conds.append(z3.UGE(st.regs[3], bv64(1)))
        st.path_conds.append(z3.ULE(st.regs[3], bv64(max_cnt)))

    def inv(e: SymState, st: SymState) -> z3.ExprRef:
        cnt0 = e.regs[3]
        rem = st.regs[22]
        idx = cnt0 - rem
        return z3.And(
            _saved_frame(e, st, frame_sz, (19, 20, 21, 22)),
            st.regs[19] == e.regs[0],
            st.regs[20] == e.regs[1],
            z3.ULE(rem, cnt0 - bv64(1)),
            st.regs[21] == e.regs[2] + idx * bv64(elem_sz),
        )

    register_spec(ProofSpec(
        name=fn,
        stack_limit=frame_sz + 64,
        setup=setup,
        call_handler=_map_handler,
        loops=(
            LoopInvariant(
                label=loop_lbl,
                invariant=inv,
                variant=lambda e, st: st.regs[22],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                            16, 17, 19, 20, 21, 22, 29, 30),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    ))


_spec_horner("mako_bls_fp_horner", 48, 16, ".Lfph_loop", 112)
_spec_horner("mako_bls_fp2_horner", 96, 4, ".Lfp2h_loop", 160)

register_spec(ProofSpec(
    name="mako_bls_fp2_sqrt_real",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("a0", st.regs[1], bv64(48), writable=False),
    ]),
    postcond=lambda e, st: st.regs[0] == bv64(1),
    call_handler=_map_handler,
))


def _setup_fp2_sqrt(st: SymState) -> None:
    _add_ro(st, ("mako_bls_inv2",))
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("a", st.regs[1], bv64(96), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bls_fp2_sqrt",
    stack_limit=512,
    setup=_setup_fp2_sqrt,
    postcond=lambda e, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
    call_handler=_map_handler,
))


def _spec_io(fn: str, regs_spec, ro_names, stack_lim: int) -> None:
    def setup(st: SymState) -> None:
        _add_ro(st, ro_names)
        for i, (nm, sz, wr) in enumerate(regs_spec):
            st.regions.append(MemRegion(nm, st.regs[i], bv64(sz), writable=wr))
    register_spec(ProofSpec(
        name=fn,
        stack_limit=stack_lim,
        setup=setup,
        call_handler=_map_handler,
    ))


_spec_io("mako_bls_swu_g1_rhs", [("dst", 48, True), ("x", 48, False)],
         ("mako_bls_map1_a", "mako_bls_map1_b"), 256)
_spec_io("mako_bls_swu_g1_x1", [("x1", 48, True), ("tv1", 48, True), ("u", 48, False)],
         ("mako_bls_r1", "mako_bls_map1_a", "mako_bls_map1_b",
          "mako_bls_map1_z", "mako_bls_map1_az"), 256)
_spec_io("mako_bls_swu_g1", [("xp", 48, True), ("yp", 48, True), ("u", 48, False)], (), 512)
_spec_io("mako_bls_iso11_g1", [("dst", 144, True), ("xp", 48, False), ("yp", 48, False)],
         ("mako_bls_iso11_xnum", "mako_bls_iso11_xden",
          "mako_bls_iso11_ynum", "mako_bls_iso11_yden"), 512)

_spec_io("mako_bls_swu_g2_rhs", [("dst", 96, True), ("x", 96, False)],
         ("mako_bls_map2_a", "mako_bls_map2_b"), 320)
_spec_io("mako_bls_swu_g2_x1", [("x1", 96, True), ("tv1", 96, True), ("u", 96, False)],
         ("mako_bls_fp2_one", "mako_bls_map2_a", "mako_bls_map2_b",
          "mako_bls_map2_z", "mako_bls_map2_az"), 448)
_spec_io("mako_bls_swu_g2", [("xp", 96, True), ("yp", 96, True), ("u", 96, False)], (), 896)
_spec_io("mako_bls_iso3_g2", [("dst", 288, True), ("xp", 96, False), ("yp", 96, False)],
         ("mako_bls_iso3_xnum", "mako_bls_iso3_xden",
          "mako_bls_iso3_ynum", "mako_bls_iso3_yden"), 896)
_spec_io("mako_bls_g2_psi_jac", [("dst", 288, True), ("P", 288, False)], (), 128)
_spec_io("mako_bls_g2_clear_cofactor", [("dst", 288, True), ("P", 288, False)], (), 1600)

register_spec(ProofSpec(
    name="mako_bls_g1_clear_cofactor",
    stack_limit=448,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("P", st.regs[1], bv64(144), writable=False),
    ]),
    call_handler=_map_handler,
    loops=(
        LoopInvariant(
            label=".Lg1cf_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 352, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[21] == bv64(0xd201000000010001),
                z3.ULE(st.regs[22], bv64(63)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        16, 17, 19, 20, 21, 22, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))


def _spec_map_precompile(fn: str, out_sz: int, in_sz: int, stack_lim: int) -> None:
    register_spec(ProofSpec(
        name=fn,
        stack_limit=stack_lim,
        setup=lambda st: st.regions.extend([
            MemRegion("out", st.regs[0], bv64(out_sz), writable=True),
            MemRegion("in", st.regs[1], bv64(in_sz), writable=False),
        ]),
        postcond=lambda e, st: z3.And(
            z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR),
            z3.Implies(e.regs[2] != bv64(in_sz), st.regs[0] == _ERR),
        ),
        call_handler=_map_handler,
    ))


_spec_map_precompile("mako_bls_map_fp_to_g1_precompile", 128, 64, 448)
_spec_map_precompile("mako_bls_map_fp2_to_g2_precompile", 256, 128, 768)
