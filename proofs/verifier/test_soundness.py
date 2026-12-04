#!/usr/bin/env python3
"""Fail-closed soundness regression suite for mako's AArch64 formal verifier."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
import z3

sys.dont_write_bytecode = True

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

import aarch64_sem  # noqa: E402
import spec_api  # noqa: E402
from aarch64_decode import decode_aarch64  # noqa: E402
from aarch64_sem import MemRegion, SymState, bv64  # noqa: E402
from obj_loader import load_object  # noqa: E402
from spec_api import (  # noqa: E402
    LoopInvariant,
    ProofSpec,
    _abstract_selects_norm,
    _try_qflia_unsat,
    _try_monotone_fastpath,
    assert_only_modified,
    check_contract_cycles,
    check_smt2_file,
    contract_return,
    regions_disjoint,
    verify_function,
)

_SOUNDNESS_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN bad_read_oob
    ldrb    w0, [x0, #8]
    ret
FN_END bad_read_oob

FN_BEGIN bad_write_oob
    strb    w1, [x0, #8]
    ret
FN_END bad_write_oob

FN_BEGIN bad_write_ro
    str     x1, [x0]
    ret
FN_END bad_write_ro

FN_BEGIN bad_write_rodata
    ADR_PAGE(x8, .Ls_const)
    ADD_PAGEOFF(x8, .Ls_const)
    str     x0, [x8]
    ret
FN_END bad_write_rodata

FN_BEGIN bad_stack_overflow
    sub     sp, sp, #512
    str     x0, [sp]
    add     sp, sp, #512
    ret
FN_END bad_stack_overflow

FN_BEGIN bad_clobber_x19
    mov     x19, #42
    ret
FN_END bad_clobber_x19

FN_BEGIN bad_clobber_sp
    sub     sp, sp, #16
    ret
FN_END bad_clobber_sp

FN_BEGIN bad_clobber_d8
    movi    v8.16b, #0x11
    ret
FN_END bad_clobber_d8

FN_BEGIN bad_sp_unaligned_bl
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #8
    bl      SYM(good_leaf)
    add     sp, sp, #8
    ldp     x29, x30, [sp], #16
    ret
FN_END bad_sp_unaligned_bl

FN_BEGIN good_leaf
    add     x0, x0, #1
    ret
FN_END good_leaf

FN_BEGIN bad_reachable_brk
    cbnz    x0, .Ltrap_hit
    ret
.Ltrap_hit:
    brk     #0x1
FN_END bad_reachable_brk

FN_BEGIN bad_loop_cases
    mov     x1, #20
.Lbad_lp:
    cbz     x1, .Lbad_lp_done
    add     x1, x1, #0
    b       .Lbad_lp
.Lbad_lp_done:
    ret
FN_END bad_loop_cases

FN_BEGIN bad_loop_step
    mov     x1, #0
.Lstep_lp:
    cmp     x1, x0
    b.hs    .Lstep_done
    add     x1, x1, #1
    b       .Lstep_lp
.Lstep_done:
    ret
FN_END bad_loop_step

FN_BEGIN bad_off_by_one
    add     x0, x0, #2
    ret
FN_END bad_off_by_one

FN_BEGIN bad_frame_leak
    str     x2, [x0]
    strb    w2, [x1]
    ret
FN_END bad_frame_leak

FN_BEGIN bad_self_rec
    stp     x29, x30, [sp, #-16]!
    bl      SYM(bad_self_rec)
    ldp     x29, x30, [sp], #16
    ret
FN_END bad_self_rec

FN_BEGIN bad_mut_a
    stp     x29, x30, [sp, #-16]!
    bl      SYM(bad_mut_b)
    ldp     x29, x30, [sp], #16
    ret
FN_END bad_mut_a

FN_BEGIN bad_mut_b
    stp     x29, x30, [sp, #-16]!
    bl      SYM(bad_mut_a)
    ldp     x29, x30, [sp], #16
    ret
FN_END bad_mut_b

FN_BEGIN bad_br_oob
    adr     x9, .Lbjt_slots
    add     x9, x9, x0, lsl #2
    br      x9
.Lbjt_slots:
    b       .Lbjt_0
    b       .Lbjt_1
.Lbjt_0:
    mov     x0, #1
    ret
.Lbjt_1:
    mov     x0, #2
    ret
FN_END bad_br_oob

SECTION_RODATA
.p2align 3
.Ls_const:
    .quad   0xdeadbeefcafebabe
"""


def _expect_fail(label: str, fn, exc_types=(AssertionError, ValueError, RuntimeError)) -> None:
    try:
        fn()
    except exc_types:
        return
    raise AssertionError(f"SOUNDNESS VIOLATION: '{label}' was NOT rejected fail-closed!")


def run_soundness_suite(td: Path | None = None) -> int:
    """Execute all 20 fail-closed soundness regression checks. Returns check count."""
    if td is None:
        with tempfile.TemporaryDirectory() as tmp:
            return run_soundness_suite(Path(tmp))

    src = td / "soundness.S"
    obj = td / "soundness.o"
    src.write_text(_SOUNDNESS_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    fns = load_object(obj)
    n = 0

    # 1-5. Memory safety: OOB read/write by 1B, write to RO region, write to rodata, stack overflow.
    _expect_fail("read_oob_1b", lambda: verify_function(
        fns["bad_read_oob"],
        ProofSpec(
            name="bad_read_oob",
            setup=lambda st: st.regions.append(MemRegion("b", st.regs[0], bv64(8), writable=False)),
        ),
    ))
    n += 1

    _expect_fail("write_oob_1b", lambda: verify_function(
        fns["bad_write_oob"],
        ProofSpec(
            name="bad_write_oob",
            setup=lambda st: st.regions.append(MemRegion("b", st.regs[0], bv64(8), writable=True)),
        ),
    ))
    n += 1

    _expect_fail("write_to_ro_region", lambda: verify_function(
        fns["bad_write_ro"],
        ProofSpec(
            name="bad_write_ro",
            setup=lambda st: st.regions.append(MemRegion("b", st.regs[0], bv64(8), writable=False)),
        ),
    ))
    n += 1

    _expect_fail("write_to_rodata", lambda: verify_function(
        fns["bad_write_rodata"], ProofSpec(name="bad_write_rodata"),
    ))
    n += 1

    _expect_fail("stack_overflow", lambda: verify_function(
        fns["bad_stack_overflow"], ProofSpec(name="bad_stack_overflow", stack_limit=256),
    ))
    n += 1

    # 6-9. AAPCS64 ABI preservation: X19, SP, SIMD D8, and 16-byte SP alignment at BL.
    _expect_fail("clobber_x19", lambda: verify_function(
        fns["bad_clobber_x19"], ProofSpec(name="bad_clobber_x19"),
    ))
    n += 1

    _expect_fail("clobber_sp", lambda: verify_function(
        fns["bad_clobber_sp"], ProofSpec(name="bad_clobber_sp"),
    ))
    n += 1

    _expect_fail("clobber_d8", lambda: verify_function(
        fns["bad_clobber_d8"], ProofSpec(name="bad_clobber_d8"),
    ))
    n += 1

    _expect_fail("sp_unaligned_at_bl", lambda: verify_function(
        fns["bad_sp_unaligned_bl"],
        ProofSpec(name="bad_sp_unaligned_bl"),
        contracts={"good_leaf": lambda st, obs: contract_return(st, "gl", x0=st.regs[0] + bv64(1))},
    ))
    n += 1

    # 10. Reachable BRK trap.
    _expect_fail("reachable_brk", lambda: verify_function(
        fns["bad_reachable_brk"], ProofSpec(name="bad_reachable_brk"),
    ))
    n += 1

    # 11-13. Loop soundness: violated base case, violated inductive step, non-decreasing variant.
    _expect_fail("loop_bad_base", lambda: verify_function(
        fns["bad_loop_cases"],
        ProofSpec(
            name="bad_loop_cases",
            loops=(LoopInvariant(
                label=".Lbad_lp",
                invariant=lambda e, st: z3.ULE(st.regs[1], bv64(10)),
                variant=lambda e, st: st.regs[1],
                havoc_regs=(1,),
            ),),
        ),
    ))
    n += 1

    _expect_fail("loop_bad_variant", lambda: verify_function(
        fns["bad_loop_cases"],
        ProofSpec(
            name="bad_loop_cases",
            loops=(LoopInvariant(
                label=".Lbad_lp",
                invariant=lambda e, st: z3.ULE(st.regs[1], bv64(20)),
                variant=lambda e, st: st.regs[1],
                havoc_regs=(1,),
            ),),
        ),
    ))
    n += 1

    _expect_fail("loop_bad_step", lambda: verify_function(
        fns["bad_loop_step"],
        ProofSpec(
            name="bad_loop_step",
            loops=(LoopInvariant(
                label=".Lstep_lp",
                invariant=lambda e, st: z3.And(st.regs[0] == e.regs[0], st.regs[1] == bv64(0)),
                variant=lambda e, st: e.regs[0] - st.regs[1],
                havoc_regs=(1,),
            ),),
        ),
    ))
    n += 1

    # 14. Functional postcondition mismatch (off-by-one).
    _expect_fail("postcond_off_by_one", lambda: verify_function(
        fns["bad_off_by_one"],
        ProofSpec(name="bad_off_by_one", postcond=lambda e, r: r.regs[0] == e.regs[0] + bv64(1)),
    ))
    n += 1

    # 15. Frame condition leak (1 stray byte).
    def _setup_leak(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(8), writable=True),
            MemRegion("extra", st.regs[1], bv64(8), writable=True),
        ])

    _expect_fail("frame_leak_1b", lambda: verify_function(
        fns["bad_frame_leak"],
        ProofSpec(
            name="bad_frame_leak",
            setup=_setup_leak,
            precond=lambda st: regions_disjoint(st.regs[0], 8, st.regs[1], 8),
            postcond=lambda e, r: assert_only_modified(e, r, ["dst"]),
        ),
    ))
    n += 1

    # 16. Circular @contract self-recursion and mutual recursion.
    _expect_fail("contract_self_rec", lambda: verify_function(
        fns["bad_self_rec"],
        ProofSpec(name="bad_self_rec"),
        contracts={"bad_self_rec": lambda st, obs: contract_return(st, "sr")},
    ))
    _expect_fail("contract_mutual_cycle", lambda: check_contract_cycles(
        {"bad_mut_a": fns["bad_mut_a"], "bad_mut_b": fns["bad_mut_b"]},
        {"bad_mut_a": ProofSpec(name="bad_mut_a"), "bad_mut_b": ProofSpec(name="bad_mut_b")},
        {
            "bad_mut_a": lambda st, obs: contract_return(st, "ma"),
            "bad_mut_b": lambda st, obs: contract_return(st, "mb"),
        },
    ))
    n += 2

    # 17. Out-of-bounds BR jump table target.
    _expect_fail("cfi_br_oob", lambda: verify_function(
        fns["bad_br_oob"],
        ProofSpec(name="bad_br_oob", precond=lambda st: z3.ULT(st.regs[0], bv64(10))),
    ))
    n += 1

    # 18. Decoder fail-closed on unmodeled/unallocated words.
    _expect_fail("decode_zero_word", lambda: decode_aarch64(0x00000000, 0))
    _expect_fail("decode_unalloc_rev32", lambda: decode_aarch64(0x5AC00C00, 0))
    n += 2

    # 19. Object loader fail-closed on truncated / invalid magic.
    bad_obj = td / "bad.o"
    bad_obj.write_bytes(b"NOT_AN_OBJECT_FILE_AT_ALL_00000000")
    _expect_fail("loader_bad_magic", lambda: load_object(bad_obj))
    trunc_obj = td / "trunc.o"
    trunc_obj.write_bytes(b"\x7fELF")
    _expect_fail("loader_truncated", lambda: load_object(trunc_obj))
    n += 2

    # 20. SMT-LIB2 proof-certificate tamper & empty checks.
    sat_smt = td / "tamper_sat.smt2"
    sat_smt.write_text(
        "(set-logic QF_BV)\n(declare-fun a () (_ BitVec 64))\n(assert (= a a))\n(check-sat)\n"
    )
    _expect_fail("smt2_sat_tamper", lambda: check_smt2_file(sat_smt))
    empty_smt = td / "tamper_empty.smt2"
    empty_smt.write_text("(set-logic QF_BV)\n(check-sat)\n")
    _expect_fail("smt2_empty", lambda: check_smt2_file(empty_smt))
    n += 2
    # 21. Call-graph contract soundness auditor fail-closed checks (orphan, cycle, unhandled BL).
    from gen_contract import audit_call_graph, generate_contract_template

    _expect_fail("audit_orphan_contract", lambda: audit_call_graph(
        {"bad_mut_a": fns["bad_mut_a"]},
        {"bad_mut_a": ProofSpec(name="bad_mut_a")},
        {"nonexistent_fn": lambda st, obs: contract_return(st, "x")},
    ))
    _expect_fail("audit_unhandled_bl", lambda: audit_call_graph(
        {"bad_mut_a": fns["bad_mut_a"], "bad_mut_b": fns["bad_mut_b"]},
        {"bad_mut_a": ProofSpec(name="bad_mut_a"), "bad_mut_b": ProofSpec(name="bad_mut_b")},
        {},
    ))
    _expect_fail("audit_stack_overflow", lambda: audit_call_graph(
        {"bad_stack_overflow": fns["bad_stack_overflow"]},
        {"bad_stack_overflow": ProofSpec(name="bad_stack_overflow", stack_limit=16)},
        {},
    ))
    tmpl = generate_contract_template(fns["bad_clobber_x19"])
    assert '@contract("bad_clobber_x19")' in tmpl and "contract_return" in tmpl
    n += 4
    # 22. Tamper-evident SMT-LIB2 proof-certificate manifest & deterministic archive checks.
    from smt2_cert import (
        build_cert_manifest, pack_cert_archive, verify_cert_archive, verify_cert_manifest,
    )
    from verify import _check_smt2_dir

    # Emit real obligations on bad_br_oob with safe precondition so certs are UNSAT.
    cert_ok_dir = td / "cert_ok"
    n_ok = verify_function(
        fns["bad_br_oob"],
        ProofSpec(name="bad_br_oob", precond=lambda st: z3.ULT(st.regs[0], bv64(2))),
        emit_dir=cert_ok_dir,
    )
    assert n_ok > 0
    build_cert_manifest(
        cert_ok_dir, {"bad_br_oob": "d" * 64}, {"bad_br_oob": n_ok}, z3.get_version_string()
    )
    arc1 = td / "certs_1.tar.gz"
    arc2 = td / "certs_2.tar.gz"
    n1, b1, s1 = pack_cert_archive(cert_ok_dir, arc1)
    n2, b2, s2 = pack_cert_archive(cert_ok_dir, arc2)
    assert n1 == n2 == n_ok and b1 == b2 and s1 == s2, "archive not bit-reproducible"
    assert verify_cert_archive(arc1, _check_smt2_dir, "", 1, False) == 0
    first_smt = sorted(cert_ok_dir.glob("*.smt2"))[0]
    orig_bytes = first_smt.read_bytes()
    first_smt.write_bytes(orig_bytes + b"; tamper\n")
    _, _, errs = verify_cert_manifest(cert_ok_dir)
    assert errs, "tampered cert byte was not rejected"
    first_smt.write_bytes(orig_bytes)
    extra_smt = cert_ok_dir / "injected.smt2"
    extra_smt.write_text("(set-logic QF_BV)\n(assert false)\n(check-sat)\n")
    _, _, errs = verify_cert_manifest(cert_ok_dir)
    assert errs, "injected extra/assert-false cert was not rejected"
    extra_smt.unlink()
    first_smt.unlink()
    _, _, errs = verify_cert_manifest(cert_ok_dir)
    assert errs, "missing cert file was not rejected"
    bad_dir = td / "cert_assert_false"
    bad_dir.mkdir(parents=True, exist_ok=True)
    (bad_dir / "vacuous.smt2").write_text("(set-logic QF_BV)\n(assert false)\n(check-sat)\n")
    _expect_fail(
        "cert_assert_false",
        lambda: build_cert_manifest(bad_dir, {"v": "0" * 64}, {"v": 1}, z3.get_version_string()),
    )
    n += 5
    # 34-36. Soundness of QF_LIA & Select-abstraction fast-paths (wraparound + aliasing).
    from spec_api import _abstract_selects_norm, _try_qflia_unsat
    xa, xb, xn, xm, xk = [z3.BitVec(s, 64) for s in ("xa", "xb", "xn", "xm", "xk")]
    assert not _try_qflia_unsat(z3.Implies(z3.BoolVal(True), z3.ULE(xa, xa + bv64(1)))), (
        "QF_LIA accepted 64-bit wraparound fallacy"
    )
    assert _try_qflia_unsat(z3.Implies(
        z3.And(z3.ULE(xa, xa + xn), z3.ULE(xb, xb + xm), z3.ULE(xa + xn, xb), z3.ULE(xk, xn)),
        z3.ULE(xa + xk, xb),
    ), timeout_ms=500), "QF_LIA failed valid non-wrapping interval lemma"
    arr = z3.Array("arr_t", z3.BitVecSort(64), z3.BitVecSort(8))
    abs_bad = _abstract_selects_norm(z3.Implies(xa != xb, z3.Select(arr, xa) == z3.Select(arr, xb)))
    s_chk = z3.SolverFor("QF_BV")
    s_chk.add(z3.Not(abs_bad))
    assert s_chk.check() == z3.sat, "Select abstraction accepted false distinct-index read equality"
    n += 3

    # 37. Proof-coverage & TCB audit report generator produces valid 100% metrics.
    from audit_report import REPORT_VERSION, build_audit_report, format_markdown

    rep = build_audit_report()
    assert rep["version"] == REPORT_VERSION
    assert rep["coverage"]["coverage_pct"] == 100.0
    assert rep["coverage"]["proven_functions"] == rep["coverage"]["total_functions"] > 0
    assert rep["machine_code"]["total_instructions"] > 0
    assert len(rep["tcb"]["tcb_sha256"]) == 64
    assert rep["smt_cache"]["total_obligations"] > 0 or rep["smt_cache"]["cached_functions"] == 0
    md = format_markdown(rep)
    assert "mako Formal Verification Audit Report" in md and rep["tcb"]["tcb_sha256"] in md
    n += 1

    # 38. ARMv8.2 FP16 + NEON SLI fail-closed check (rejects false FP16/SLI postcondition).
    fp16_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_fp16_bad\n"
        "    ins     v0.h[0], w0\n"
        "    fcvtzs  w0, h0\n"
        "    ret\n"
        "FN_END snd_fp16_bad\n"
    )
    fp16_s = td / "snd_fp16_bad.S"
    fp16_o = td / "snd_fp16_bad.o"
    fp16_s.write_text(fp16_asm)
    subprocess.run(
        [
            "clang", "-arch", "arm64", "-march=armv8.5-a+fp16",
            f"-I{Path(__file__).resolve().parents[2] / 'include'}",
            "-c", str(fp16_s), "-o", str(fp16_o),
        ],
        check=True,
    )
    fp16_fn = load_object(fp16_o)["snd_fp16_bad"]
    # Valid: FP16 NaN (0x7E00) converts to 0 under ARMv8 FCVTZS_H.
    verify_function(
        fp16_fn,
        ProofSpec(
            name="snd_fp16_nan_ok",
            precond=lambda st: (st.regs[0] & bv64(0xFFFF)) == bv64(0x7E00),
            postcond=lambda _e, r: (r.regs[0] & bv64(0xFFFFFFFF)) == bv64(0),
        ),
    )
    # Invalid: asserting FCVTZS_H(h0) != 0 for all inputs must fail closed (NaN / 0 -> 0).
    _expect_fail(
        "fp16_false_post",
        lambda: verify_function(
            fp16_fn,
            ProofSpec(name="snd_fp16_bad", postcond=lambda _e, r: r.regs[0] != bv64(0)),
        ),
    )
    n += 1

    # 39-44. Interprocedural @contract Z3 behavioral-subtyping soundness checker.
    from check_contracts import check_all_contracts, check_contract_soundness

    cc_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_cc_add1\n"
        "    add     x0, x0, #1\n"
        "    mov     x1, #7\n"
        "    ret\n"
        "FN_END snd_cc_add1\n"
        "FN_BEGIN snd_cc_store\n"
        "    str     x1, [x0]\n"
        "    mov     x0, #0\n"
        "    ret\n"
        "FN_END snd_cc_store\n"
    )
    cc_s = td / "snd_cc.S"
    cc_o = td / "snd_cc.o"
    cc_s.write_text(cc_asm)
    subprocess.run(
        [
            "clang", "-arch", "arm64",
            f"-I{Path(__file__).resolve().parents[2] / 'include'}",
            "-c", str(cc_s), "-o", str(cc_o),
        ],
        check=True,
    )
    cc_fns = load_object(cc_o)
    sp_add1 = ProofSpec(
        name="snd_cc_add1",
        precond=lambda st: z3.ULT(st.regs[0], bv64(100)),
        postcond=lambda e, r: z3.And(
            r.regs[0] == e.regs[0] + bv64(1), z3.ULT(r.regs[0], bv64(101))
        ),
    )
    verify_function(cc_fns["snd_cc_add1"], sp_add1)
    # 39. Valid @contract (strengthened precond + sound weakened postcond) PASSES.
    def _cc_good(st, obs):
        obs.append(("pre", z3.ULT(st.regs[0], bv64(50))))
        ret = z3.BitVec(f"ret_{st.steps}", 64)
        x0_in = st.regs[0]
        contract_return(st, "cc_good", x0=ret)
        st.path_conds.append(ret == x0_in + bv64(1))
        st.path_conds.append(z3.ULT(ret, bv64(200)))

    res_good = check_contract_soundness("snd_cc_add1", cc_fns["snd_cc_add1"], sp_add1, _cc_good)
    assert res_good.pre_checked and res_good.post_checked and res_good.obligations >= 3
    # 40. Unsound @contract with weaker precondition is REJECTED.
    def _cc_weak_pre(st, obs):
        obs.append(("pre", z3.ULT(st.regs[0], bv64(200))))
        x0_in = st.regs[0]
        contract_return(st, "cc_weak_pre", x0=x0_in + bv64(1))

    _expect_fail(
        "cc_weak_pre",
        lambda: check_contract_soundness(
            "snd_cc_add1", cc_fns["snd_cc_add1"], sp_add1, _cc_weak_pre
        ),
    )
    # 41. Unsound @contract with stronger/false postcondition is REJECTED.
    def _cc_strong_post(st, obs):
        obs.append(("pre", z3.ULT(st.regs[0], bv64(100))))
        x0_in = st.regs[0]
        contract_return(st, "cc_strong_post", x0=x0_in + bv64(2))

    _expect_fail(
        "cc_strong_post",
        lambda: check_contract_soundness(
            "snd_cc_add1", cc_fns["snd_cc_add1"], sp_add1, _cc_strong_post
        ),
    )
    # 42. Unsound @contract clobbering callee-saved X19 is REJECTED.
    def _cc_bad_abi(st, obs):
        obs.append(("pre", z3.ULT(st.regs[0], bv64(100))))
        x0_in = st.regs[0]
        contract_return(st, "cc_bad_abi", x0=x0_in + bv64(1))
        st.regs[19] = bv64(0)

    _expect_fail(
        "cc_bad_abi",
        lambda: check_contract_soundness(
            "snd_cc_add1", cc_fns["snd_cc_add1"], sp_add1, _cc_bad_abi
        ),
    )
    # 43. Unsound @contract forgetting to clobber written caller-saved X1 is REJECTED.
    def _cc_no_clob(st, obs):
        obs.append(("pre", z3.ULT(st.regs[0], bv64(100))))
        st.regs[0] = st.regs[0] + bv64(1)

    _expect_fail(
        "cc_no_clob",
        lambda: check_contract_soundness(
            "snd_cc_add1", cc_fns["snd_cc_add1"], sp_add1, _cc_no_clob
        ),
    )
    # 44. Unsound @contract omitting memory write/havoc for mutating callee is REJECTED.
    sp_store = ProofSpec(
        name="snd_cc_store",
        setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(8), writable=True)),
        postcond=lambda e, r: z3.And(
            r.regs[0] == bv64(0), r.mem.load(e.regs[0], 8) == e.regs[1]
        ),
    )
    verify_function(cc_fns["snd_cc_store"], sp_store)
    def _cc_missing_mem(st, obs):
        contract_return(st, "cc_missing_mem", x0=bv64(0))

    _expect_fail(
        "cc_missing_mem",
        lambda: check_contract_soundness(
            "snd_cc_store", cc_fns["snd_cc_store"], sp_store, _cc_missing_mem
        ),
    )
    def _cc_valid_mem(st, obs):
        ptr, val = st.regs[0], st.regs[1]
        st.mem = st.mem.store(ptr, val, 8)
        contract_return(st, "cc_valid_mem", x0=bv64(0))

    res_mem = check_contract_soundness(
        "snd_cc_store", cc_fns["snd_cc_store"], sp_store, _cc_valid_mem
    )

    # 45. NEON structure LD2/ST2 OOB memory safety must fail closed.
    ns_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_ld2_oob\n"
        "    ld2     {v0.2d, v1.2d}, [x0]\n"
        "    ret\n"
        "FN_END snd_ld2_oob\n"
    )
    ns_s = td / "snd_ld2_oob.S"
    ns_o = td / "snd_ld2_oob.o"
    ns_s.write_text(ns_asm)
    subprocess.run(
        [
            "clang", "-arch", "arm64",
            f"-I{Path(__file__).resolve().parents[2] / 'include'}",
            "-c", str(ns_s), "-o", str(ns_o),
        ],
        check=True,
    )
    ns_fn = load_object(ns_o)["snd_ld2_oob"]
    # LD2 {v0.2d, v1.2d} reads 32 bytes; a 16-byte region MUST be rejected!
    _expect_fail(
        "ld2_oob_16b",
        lambda: verify_function(
            ns_fn,
            ProofSpec(
                name="snd_ld2_oob_16",
                setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], bv64(16))),
            ),
        ),
    )
    # With a 32-byte readable region, LD2 succeeds cleanly.
    verify_function(
        ns_fn,
        ProofSpec(
            name="snd_ld2_ok_32",
            setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], bv64(32))),
        ),
    )
    n += 1
    assert res_mem.post_checked and not res_mem.frame_checked
    n += 6

    # 46-49. Proof-spec vacuity & dead-assumption detection (check_vacuity.py).
    from check_vacuity import check_spec_vacuity

    # 46. Contradictory entry precond (x0 > 10 && x0 < 5) must be flagged UNSAT with core.
    vr_pre = check_spec_vacuity(
        fns["good_leaf"],
        ProofSpec(
            name="good_leaf",
            precond=lambda s: z3.And(z3.UGT(s.regs[0], bv64(10)), z3.ULT(s.regs[0], bv64(5))),
            postcond=lambda e, r: r.regs[0] == bv64(999),
        ),
    )
    assert vr_pre.entry_status == "unsat" and vr_pre.issues, "vacuous precond not caught!"
    assert vr_pre.issues[0].unsat_core, "expected non-empty unsat core for vacuous precond"
    n += 1
    # 47. Impossible wrapping memory region (base == 0xFFFFFFFFFFFFFFF8, len == 16) fails.
    vr_reg = check_spec_vacuity(
        fns["good_leaf"],
        ProofSpec(
            name="good_leaf",
            setup=lambda st: st.regions.append(
                MemRegion("wrap", bv64(0xFFFFFFFFFFFFFFF8), bv64(16), writable=True)
            ),
            postcond=lambda e, r: z3.BoolVal(True),
        ),
    )
    assert vr_reg.entry_status == "unsat" and vr_reg.issues, "wrapping region not caught!"
    n += 1
    # 48. Contradictory LoopInvariant must be flagged loop_inv_unsat.
    lp_fn = fns["bad_loop_step"]
    lp_lbl = sorted(lp_fn.local_syms.values())[0]
    vr_lp = check_spec_vacuity(
        lp_fn,
        ProofSpec(
            name="bad_loop_step",
            loops=[
                LoopInvariant(
                    label=lp_lbl,
                    invariant=lambda e, s: z3.And(s.regs[0] == bv64(1), s.regs[0] == bv64(2)),
                    variant=lambda e, s: s.regs[0],
                    havoc_regs=(0,),
                )
            ],
            postcond=lambda e, r: z3.BoolVal(True),
        ),
    )
    assert any(iss.kind == "loop_inv_unsat" for iss in vr_lp.issues), "vacuous loop not caught!"
    n += 1
    # 49. Sound non-vacuous spec + loop passes with functional postcond classification.
    vr_ok = check_spec_vacuity(
        lp_fn,
        ProofSpec(
            name="bad_loop_step",
            precond=lambda s: z3.ULE(s.regs[0], bv64(100)),
            loops=[
                LoopInvariant(
                    label=lp_lbl,
                    invariant=lambda e, s: z3.ULE(s.regs[0], e.regs[0]),
                    variant=lambda e, s: s.regs[0],
                    havoc_regs=(0,),
                )
            ],
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    assert vr_ok.entry_status == "sat" and not vr_ok.issues, f"valid spec failed: {vr_ok}"
    assert vr_ok.postcond_kind == "functional", f"expected functional, got {vr_ok.postcond_kind}"
    n += 1

    # 50. NEON widening SMULL2 upper-half lane mismatch must fail closed.
    nw_bad_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_smull2_hi\n"
        "    smull2  v0.2d, v0.4s, v1.4s\n"
        "    umov    x0, v0.d[0]\n"
        "    ret\n"
        "FN_END snd_smull2_hi\n"
    )
    nw_s = td / "snd_nw.S"
    nw_o = td / "snd_nw.o"
    nw_s.write_text(nw_bad_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(nw_s), "-o", str(nw_o)],
        check=True,
    )
    nw_fn = load_object(nw_o)["snd_smull2_hi"]
    # Claiming SMULL2 multiplies the LOW 32-bit lanes [31:0] instead of HIGH [95:64] must fail!
    _expect_fail(
        "neon_smull2_wrong_half",
        lambda: verify_function(
            nw_fn,
            ProofSpec(
                name="snd_smull2_hi",
                postcond=lambda e, r: r.regs[0]
                == (
                    z3.SignExt(32, z3.Extract(31, 0, e.vregs[0]))
                    * z3.SignExt(32, z3.Extract(31, 0, e.vregs[1]))
                ),
            ),
        ),
    )
    n += 1

    # 51. QF_LIA constant-divisor & MSB fast-path must fail closed on off-by-one UREM.
    rem_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_rem288_bad\n"
        "    mov     x1, #288\n"
        "    udiv    x2, x0, x1\n"
        "    msub    x0, x2, x1, x0\n"
        "    ret\n"
        "FN_END snd_rem288_bad\n"
    )
    rem_s = td / "snd_rem.S"
    rem_o = td / "snd_rem.o"
    rem_s.write_text(rem_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(rem_s), "-o", str(rem_o)],
        check=True,
    )
    rem_fn = load_object(rem_o)["snd_rem288_bad"]
    _expect_fail(
        "qflia_const_div_off_by_one",
        lambda: verify_function(
            rem_fn,
            ProofSpec(
                name="snd_rem288_bad",
                postcond=lambda e, r: z3.And(
                    r.regs[0] == z3.URem(e.regs[0], bv64(288)) + bv64(1),
                    z3.Extract(63, 63, r.regs[0]) == z3.BitVecVal(0, 1),
                ),
            ),
        ),
    )
    n += 1

    # 52. Base-memory Select EUF->BV abstraction must fail closed when regions may overlap.
    ov_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_bsel_alias\n"
        "    ldr     x2, [x0]\n"
        "    str     x1, [x2]\n"
        "    ldr     x0, [x3]\n"
        "    ret\n"
        "FN_END snd_bsel_alias\n"
    )
    ov_s = td / "snd_bsel.S"
    ov_o = td / "snd_bsel.o"
    ov_s.write_text(ov_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(ov_s), "-o", str(ov_o)],
        check=True,
    )
    ov_fn = load_object(ov_o)["snd_bsel_alias"]
    _expect_fail(
        "base_sel_missing_disjoint_fails_closed",
        lambda: verify_function(
            ov_fn,
            ProofSpec(
                name="snd_bsel_alias",
                setup=lambda st: st.regions.extend([
                    MemRegion("hdr", st.regs[0], 8, writable=False),
                    MemRegion("dst", st.mem.load(st.regs[0], 8), 8, writable=True),
                    MemRegion("other", st.regs[3], 8, writable=False),
                ]),
                # Intentionally omit disjointness between dst and other!
                postcond=lambda e, r: r.regs[0] == e.mem.load(e.regs[3], 8),
            ),
        ),
    )
    n += 1

    # 53. QF_NIA nonlinear BMUL + Concat/Extract abstraction must fail closed on off-by-one.
    nm_x, nm_y = z3.BitVecs("nm_x nm_y", 64)
    nm_bad = z3.Implies(
        z3.And(z3.ULE(nm_x, 4096), z3.ULE(nm_y, 4096)),
        z3.ULE(nm_x * nm_y + 1, nm_x * nm_y),
    )
    if _try_qflia_unsat(nm_bad, timeout_ms=500, allow_nia=True):
        raise AssertionError("soundness failure: QF_NIA proved false nonlinear BMUL inequality")
    nm_ok = z3.Implies(
        z3.And(z3.ULE(nm_x, 4096), z3.ULE(nm_y, 4096), z3.ULT(nm_x, 4096)),
        z3.ULE((nm_x + 1) * nm_y, z3.BitVecVal(4096, 64) * nm_y),
    )
    if not _try_qflia_unsat(nm_ok, timeout_ms=500, allow_nia=True):
        raise AssertionError("QF_NIA failed to prove valid bounded nonlinear BMUL inequality")
    n += 1

    # 54. Z3 AST get_id() refcount recycling must never alias distinct Select indices.
    rc_m = z3.Array("rc_mem", z3.BitVecSort(64), z3.BitVecSort(8))
    rc_a, rc_b = z3.BitVecs("rc_a rc_b", 64)
    rc_sels = [z3.Select(rc_m, rc_a + z3.BitVecVal(i, 64) + rc_b) for i in range(32)]
    rc_false = z3.Implies(
        z3.And(*[rc_sels[i] == z3.BitVecVal(i & 0xFF, 8) for i in range(31)]),
        rc_sels[31] == z3.BitVecVal(0, 8),
    )
    rc_sv = z3.SolverFor("QF_BV")
    rc_sv.add(z3.Not(_abstract_selects_norm(rc_false)))
    if rc_sv.check() != z3.sat:
        raise AssertionError("soundness failure: AST get_id() recycling aliased Select in norm")
    if _try_qflia_unsat(rc_false, timeout_ms=500, allow_nia=True):
        raise AssertionError("soundness failure: AST get_id() recycling aliased Select in qflia")
    n += 1

    # 55. VSQDMULH MIN_INT*MIN_INT saturation must saturate to MAX_INT (fail-closed on wrap).
    sqd_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_sqdmulh_sat\n"
        "    dup     v0.4s, w0\n"
        "    sqdmulh v0.4s, v0.4s, v0.4s\n"
        "    umov    w0, v0.s[0]\n"
        "    ret\n"
        "FN_END snd_sqdmulh_sat\n"
    )
    sqd_s = td / "snd_sqdmulh.S"
    sqd_o = td / "snd_sqdmulh.o"
    sqd_s.write_text(sqd_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(sqd_s), "-o", str(sqd_o)],
        check=True,
    )
    sqd_fn = load_object(sqd_o)["snd_sqdmulh_sat"]
    _expect_fail(
        "sqdmulh_min_x_min_must_not_wrap",
        lambda: verify_function(
            sqd_fn,
            ProofSpec(
                name="snd_sqdmulh_bad",
                precond=lambda st: z3.Extract(31, 0, st.regs[0]) == z3.BitVecVal(0x80000000, 32),
                postcond=lambda e, r: z3.Extract(31, 0, r.regs[0]) == z3.BitVecVal(0x80000000, 32),
            ),
        ),
    )
    verify_function(
        sqd_fn,
        ProofSpec(
            name="snd_sqdmulh_ok",
            precond=lambda st: z3.Extract(31, 0, st.regs[0]) == z3.BitVecVal(0x80000000, 32),
            postcond=lambda e, r: z3.Extract(31, 0, r.regs[0]) == z3.BitVecVal(0x7FFFFFFF, 32),
        ),
    )
    n += 1

    # 56. QF_BVFP logic selection & AUFBV ForAll Skolem+Select(Store) fast-path must fail closed.
    fp_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_fp_cmpz\n"
        "    dup     v0.4s, w0\n"
        "    fcmeq   v1.4s, v0.4s, #0.0\n"
        "    fcmgt   v2.4s, v0.4s, #0.0\n"
        "    orr     v1.16b, v1.16b, v2.16b\n"
        "    umov    w0, v1.s[0]\n"
        "    ret\n"
        "FN_END snd_fp_cmpz\n"
    )
    fp_s = td / "snd_fp_cmpz.S"
    fp_o = td / "snd_fp_cmpz.o"
    fp_s.write_text(fp_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(fp_s), "-o", str(fp_o)],
        check=True,
    )
    fp_fn = load_object(fp_o)["snd_fp_cmpz"]
    _expect_fail(
        "fp_cmpz_negative_not_ge_zero",
        lambda: verify_function(
            fp_fn,
            ProofSpec(
                name="snd_fp_cmpz_bad",
                precond=lambda st: z3.Not(z3.fpIsNaN(z3.fpBVToFP(
                    z3.Extract(31, 0, st.regs[0]), z3.Float32()
                ))),
                postcond=lambda e, r: z3.Extract(31, 0, r.regs[0]) == z3.BitVecVal(0xFFFFFFFF, 32),
            ),
        ),
    )
    au_m = z3.Array("au_m", z3.BitVecSort(64), z3.BitVecSort(8))
    au_x, au_y, au_n, au_k, au_i = z3.BitVecs("au_x au_y au_n au_k au_i", 64)
    au_v = z3.BitVec("au_v", 8)
    au_bad = z3.Implies(
        z3.And(
            z3.ULT(au_k, au_n),
            z3.ForAll([au_i], z3.Implies(z3.ULT(au_i, au_n), z3.Select(au_m, au_y + au_i) == 0)),
        ),
        z3.ForAll(
            [au_i],
            z3.Implies(
                z3.ULT(au_i, au_n),
                z3.Select(z3.Store(au_m, au_x + au_k, au_v), au_y + au_i) == 0,
            ),
        ),
    )
    if _try_monotone_fastpath(au_bad, "AUFBV"):
        raise AssertionError("soundness failure: AUFBV Skolem fastpath proved overlapping Store")
    n += 1

    # 57. LoopInvariant must reject string or out-of-range havoc_regs/havoc_vregs at construction.
    for bad_kw in ({"havoc_regs": ("x0",)}, {"havoc_regs": (31,)}, {"havoc_vregs": ("v0",)}):
        try:
            LoopInvariant(
                label=".Lbad",
                invariant=lambda e, s: z3.BoolVal(True),
                variant=lambda e, s: bv64(0),
                **bad_kw,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"soundness failure: LoopInvariant accepted {bad_kw!r}")
    n += 1

    # 58. verify_function itself must fail closed on vacuous entry or vacuous LoopInvariant.
    vac_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_vac_loop\n"
        "    cbz     x0, .Lvac_leaf\n"
        "    stp     x29, x30, [sp, #-16]!\n"
        ".Lvac_lp:\n"
        "    cbz     x0, .Lvac_done\n"
        "    sub     x0, x0, #1\n"
        "    b       .Lvac_lp\n"
        ".Lvac_done:\n"
        "    ldp     x29, x30, [sp], #16\n"
        ".Lvac_leaf:\n"
        "    mov     x0, #0\n"
        "    ret\n"
        "FN_END snd_vac_loop\n"
    )
    vac_s = td / "snd_vac_loop.S"
    vac_o = td / "snd_vac_loop.o"
    vac_s.write_text(vac_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(vac_s), "-o", str(vac_o)],
        check=True,
    )
    vac_fn = load_object(vac_o)["snd_vac_loop"]
    _expect_fail(
        "vacuous_loop_havoc_sp_false_must_fail_in_verify",
        lambda: verify_function(
            vac_fn,
            ProofSpec(
                name="snd_vac_loop_bad",
                loops=(LoopInvariant(
                    label=".Lvac_lp",
                    invariant=lambda e, s: s.sp == e.sp - bv64(16),
                    variant=lambda e, s: s.regs[0],
                    havoc_regs=(0,),
                    havoc_sp=False,
                ),),
                postcond=lambda e, r: r.regs[0] == bv64(0),
            ),
        ),
    )
    _expect_fail(
        "vacuous_entry_precond_must_fail_in_verify",
        lambda: verify_function(
            vac_fn,
            ProofSpec(
                name="snd_vac_entry_bad",
                precond=lambda st: z3.And(st.regs[0] == bv64(1), st.regs[0] == bv64(2)),
                postcond=lambda e, r: r.regs[0] == bv64(99),
            ),
        ),
    )
    n += 1

    # 59. check_vacuity._strip_rodata_ites must prove SAT soundly and never claim SAT on UNSAT.
    from check_vacuity import _check_sat_with_core
    ro_b = z3.BitVec("robase_1", 64)
    ro_a = z3.BitVec("ro_test_addr", 64)
    ro_m = z3.Array("ro_test_mem", z3.BitVecSort(64), z3.BitVecSort(8))
    ro_g = z3.And(z3.UGE(ro_a, ro_b), z3.ULE(bv64(1), bv64(8)), z3.ULE(ro_a - ro_b, bv64(7)))
    ro_ite = z3.If(ro_g, z3.BitVecVal(0x42, 8), z3.Select(ro_m, ro_a))
    st_sat, _ = _check_sat_with_core(
        [("c0", ro_ite == z3.BitVecVal(0x11, 8)), ("c1", z3.ULT(ro_b, bv64(0x1000)))], 1000
    )
    if st_sat != "sat":
        raise AssertionError(f"soundness failure: rodata SAT witness returned {st_sat}")
    st_unsat, core_u = _check_sat_with_core(
        [("c0", ro_g), ("c1", ro_ite == z3.BitVecVal(0x11, 8))], 1000
    )
    if st_unsat != "unsat" or not core_u:
        raise AssertionError(f"soundness failure: rodata UNSAT misclassified as {st_unsat}")
    n += 1

    # 60. isa_neon_idx.py: SQDMLAL ARMv8 two-step saturation (0x7FFFFFF5) & SQRSHRUN clamping.
    idx_snd_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd_sqdmlal_exact\n"
        "    movz    w0, #0x8000\n"
        "    dup     v0.4h, w0\n"
        "    dup     v1.8h, w0\n"
        "    mov     w2, #-10\n"
        "    dup     v2.4s, w2\n"
        "    sqdmlal v2.4s, v0.4h, v1.h[3]\n"
        "    umov    w0, v2.s[0]\n"
        "    ret\n"
        "FN_END snd_sqdmlal_exact\n"
        "FN_BEGIN snd_sqrshrun_neg\n"
        "    dup     v0.8h, w0\n"
        "    sqrshrun v1.8b, v0.8h, #4\n"
        "    umov    w0, v1.b[0]\n"
        "    ret\n"
        "FN_END snd_sqrshrun_neg\n"
    )
    ixs_s = td / "snd_neon_idx.S"
    ixs_o = td / "snd_neon_idx.o"
    ixs_s.write_text(idx_snd_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(ixs_s), "-o", str(ixs_o)],
        check=True,
    )
    ixs_fns = load_object(ixs_o)
    # ARMv8 SQDMLAL saturates 2*a*b to 0x7FFFFFFF first, then adds -10 -> 0x7FFFFFF5.
    verify_function(
        ixs_fns["snd_sqdmlal_exact"],
        ProofSpec(name="snd_sqdmlal_ok", postcond=lambda e, r: r.regs[0] == bv64(0x7FFFFFF5)),
    )
    _expect_fail(
        "sqdmlal_single_sat_must_fail",
        lambda: verify_function(
            ixs_fns["snd_sqdmlal_exact"],
            ProofSpec(name="snd_sqdmlal_bad", postcond=lambda e, r: r.regs[0] == bv64(0x7FFFFFF6)),
        ),
    )
    # Negative signed input to SQRSHRUN must saturate to 0 (rejecting non-zero wraparound).
    verify_function(
        ixs_fns["snd_sqrshrun_neg"],
        ProofSpec(
            name="snd_sqrshrun_ok",
            precond=lambda st: z3.Extract(15, 0, st.regs[0]) < z3.BitVecVal(-16, 16),
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    _expect_fail(
        "sqrshrun_neg_nonzero_must_fail",
        lambda: verify_function(
            ixs_fns["snd_sqrshrun_neg"],
            ProofSpec(
                name="snd_sqrshrun_bad",
                precond=lambda st: z3.Extract(15, 0, st.regs[0]) == z3.BitVecVal(0xFFF0, 16),
                postcond=lambda e, r: r.regs[0] == bv64(0xFF),
            ),
        ),
    )
    n += 1

    # 61. _const_bv_bounds + _ranges_disjoint diff-bounds: exact hit AND off-by-one/wrap rejection.
    from aarch64_sem import _abstract_base_selects, _const_bv_bounds, _ranges_disjoint

    sp_b = z3.BitVec("snd61_sp", 64)
    c_b = z3.Bool("snd61_c")
    x8_b = z3.BitVec("snd61_x8", 8)
    clz_ok = z3.ZeroExt(56, z3.If(c_b, z3.BitVecVal(0, 8), z3.BitVecVal(7, 8)))
    clz_hit = z3.ZeroExt(56, z3.If(c_b, z3.BitVecVal(0, 8), z3.BitVecVal(8, 8)))
    assert _ranges_disjoint(sp_b - bv64(8) + clz_ok, 1, sp_b - bv64(64), 8, ()), (
        "diff-bounds should prove sp-8+[0..7] disjoint from sp-64..sp-56"
    )
    assert not _ranges_disjoint(sp_b - bv64(8) + clz_hit, 1, sp_b, 1, ()), (
        "diff-bounds must reject sp-8+[0..8] vs sp (collides at +8)"
    )
    wrap_bnds = _const_bv_bounds(bv64(0xFFFFFFFFFFFFFFF8) + z3.ZeroExt(56, x8_b))
    assert wrap_bnds == (0, (1 << 64) - 1), (
        f"_const_bv_bounds must not wrap on 64-bit BADD overflow: got {wrap_bnds}"
    )
    n += 1

    # 62. Constant-base (fixed & symbolic) intervals + 3-way same_or_disj soundness.
    p62 = z3.BitVec("snd62_p", 64)
    q62 = z3.BitVec("snd62_q", 64)
    sp62 = z3.BitVec("snd62_sp", 64)
    len62 = z3.BitVec("snd62_len", 64)
    same_conds = (
        z3.ULE(p62, p62 + bv64(32)),
        z3.ULE(q62, q62 + bv64(32)),
        z3.Or(p62 == q62, z3.ULE(p62 + bv64(32), q62), z3.ULE(q62 + bv64(32), p62)),
    )
    assert _ranges_disjoint(p62, 8, q62 + bv64(8), 8, same_conds), (
        "same_or_disj should prove [p,p+8) disjoint from [q+8,q+16)"
    )
    assert not _ranges_disjoint(p62, 8, q62 + bv64(4), 8, same_conds), (
        "same_or_disj must reject [p,p+8) vs [q+4,q+12) (overlaps when p==q)"
    )
    # Without non-wrap ULE(C, C+len), [C, C+len) can wrap around 2^64 and hit sp62-16!
    wrap_base = bv64(0xFFFFFFFFFFFFFFE0)
    wrap_conds = (
        z3.UGE(sp62, bv64(0x10000000)),
        z3.ULE(bv64(0x10000018), len62),
        z3.Or(z3.ULE(wrap_base + len62, sp62 - bv64(256)), z3.UGE(wrap_base, sp62)),
    )
    assert not _ranges_disjoint(
        wrap_base + bv64(0x10000010), 8, sp62 - bv64(16), 8, wrap_conds
    ), "constant-base symbolic interval without ULE(C, C+len) must not claim disjointness"
    n += 1

    # 63. Canonical Concat flattening in _abstract_base_selects + lazy s_idx_ext soundness.
    arr63 = z3.Array("snd63_mem", z3.BitVecSort(64), z3.BitVecSort(8))
    b63 = z3.BitVec("snd63_b", 64)
    sp63 = z3.BitVec("snd63_sp", 64)
    idx63 = z3.BitVec("snd63_idx", 64)
    nested_ptr = z3.Select(arr63, b63 + bv64(7))
    for off_i in range(6, -1, -1):
        nested_ptr = z3.Concat(nested_ptr, z3.Select(arr63, b63 + bv64(off_i)))
    flat_ptr = z3.Concat(*[z3.Select(arr63, b63 + bv64(i)) for i in range(7, -1, -1)])
    ap_nested = _abstract_base_selects(nested_ptr)
    ap_flat = _abstract_base_selects(flat_ptr)
    assert ap_nested is not None and ap_flat is not None
    assert ap_nested.get_id() == ap_flat.get_id(), (
        "nested vs flat Concat of base Selects must canonicalize to identical AST ID"
    )
    cap63 = z3.Concat(*[z3.Select(arr63, b63 + bv64(8 + i)) for i in range(7, -1, -1)])
    base_ic = (
        z3.UGE(sp63, bv64(0x10000000)),
        z3.ULE(cap63, bv64(1024)),
        z3.ULE(nested_ptr, nested_ptr + cap63 * bv64(8)),
        z3.Or(z3.ULE(nested_ptr + cap63 * bv64(8), sp63 - bv64(256)), z3.UGE(nested_ptr, sp63)),
        z3.Not(z3.Extract(63, 63, idx63) == z3.BitVecVal(1, 1)),
    )
    ok_ic = base_ic + (z3.Or(idx63 == bv64(-14), z3.ULT(idx63, cap63)),)
    bad_ic = base_ic + (z3.Or(idx63 == bv64(-14), z3.ULE(idx63, cap63)),)
    from aarch64_sem import _conds_to_idx

    assert _ranges_disjoint(
        flat_ptr + idx63 * bv64(8), 8, sp63 - bv64(8), 8, (), _conds_to_idx(ok_ic)
    ), "canonical Concat + s_idx_ext should prove idx < cap disjoint from stack"
    assert not _ranges_disjoint(
        flat_ptr + idx63 * bv64(8), 8, sp63 - bv64(8), 8, (), _conds_to_idx(bad_ic)
    ), "s_idx_ext must reject idx <= cap (out-of-bounds at idx == cap)"
    n += 1

    # 64. Step 5b QF_AUFBV Select(Store) -> QF_UFLIA expansion must reject overlapping Store!
    from spec_api import _prove_single

    mem64 = z3.Array("snd64_mem", z3.BitVecSort(64), z3.BitVecSort(8))
    a64 = z3.BitVec("snd64_a", 64)
    b64 = z3.BitVec("snd64_b", 64)
    v64 = z3.BitVec("snd64_v", 8)
    _prove_single(
        "snd64_disj_store_ok",
        z3.Implies(a64 != b64, z3.Select(z3.Store(mem64, a64, v64), b64) == z3.Select(mem64, b64)),
        None,
        "snd64",
        0,
    )
    _expect_fail(
        "step2c_colliding_store_must_fail",
        lambda: _prove_single(
            "snd64_overlap_bad",
            z3.Implies(
                v64 != z3.Select(mem64, b64),
                z3.Select(z3.Store(mem64, a64, v64), b64) == z3.Select(mem64, b64),
            ),
            None,
            "snd64",
            1,
        ),
    )
    n += 1

    # 65. _reduce_store_selects: disjoint Store eliminated, aliasing Store & ForAll untouched.
    from spec_api import _reduce_store_selects

    sp65 = z3.BitVec("snd65_sp", 64)
    l65 = z3.BitVec("snd65_lsp", 64)
    mem65 = z3.Array("snd65_mem", z3.BitVecSort(64), z3.BitVecSort(8))
    bvc65 = (
        z3.UGE(sp65, bv64(0x10000000)),
        z3.ULE(sp65, bv64(0x7FFF_FFFF_FFFF_FFF0)),
        z3.Or(
            z3.ULE(bv64(0x10000000) + bv64(64), sp65 - bv64(256)),
            z3.UGE(bv64(0x10000000), sp65),
        ),
    )
    ic65 = bvc65 + (l65 == sp65 - bv64(96),)
    st65 = z3.Store(mem65, bv64(0x10000008), z3.BitVecVal(0xAA, 8))
    red_ok = _reduce_store_selects(z3.Select(st65, l65), bvc65, ic65)
    assert not z3.is_store(red_ok.arg(0)), (
        f"_reduce_store_selects must eliminate disjoint Store, got {red_ok}"
    )
    red_alias = _reduce_store_selects(z3.Select(st65, z3.BitVec("snd65_unk", 64)), bvc65, ic65)
    assert z3.is_store(red_alias.arg(0)), (
        "_reduce_store_selects must NOT eliminate potentially aliasing Store"
    )
    q65 = z3.BitVec("snd65_q", 64)
    fa65 = z3.ForAll([q65], z3.Select(st65, q65) == z3.Select(mem65, q65))
    assert _reduce_store_selects(fa65, bvc65, ic65).get_id() == fa65.get_id(), (
        "_reduce_store_selects must not descend into quantified formulas"
    )
    n += 1
    # 66. FMAXNM sNaN parity & directed FCVT overflow/tie rounding must fail closed.
    fpc_snd_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd66_fmaxnm_snan\n"
        "    fmov    s0, w0\n"
        "    fmov    s1, w1\n"
        "    fmaxnm  s2, s0, s1\n"
        "    fmov    w0, s2\n"
        "    ret\n"
        "FN_END snd66_fmaxnm_snan\n"
        "FN_BEGIN snd66_fcvt_ovf\n"
        "    fmov    d0, x0\n"
        "    fcvtns  w0, d0\n"
        "    ret\n"
        "FN_END snd66_fcvt_ovf\n"
    )
    fpc_s = td / "snd_fp_cvt.S"
    fpc_o = td / "snd_fp_cvt.o"
    fpc_s.write_text(fpc_snd_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(fpc_s), "-o", str(fpc_o)],
        check=True,
    )
    fn_fpc = load_object(fpc_o)
    _expect_fail(
        "fmaxnm_snan_must_not_return_number",
        lambda: verify_function(
            fn_fpc["snd66_fmaxnm_snan"],
            ProofSpec(
                name="snd66_fmaxnm_snan",
                precond=lambda st: z3.And(
                    st.regs[0] == bv64(0x7F800001),
                    st.regs[1] == bv64(0x3FC00000),
                ),
                postcond=lambda e, r: r.regs[0] == bv64(0x3FC00000),
            ),
        ),
    )
    verify_function(
        fn_fpc["snd66_fmaxnm_snan"],
        ProofSpec(
            name="snd66_fmaxnm_snan_ok",
            precond=lambda st: z3.And(
                st.regs[0] == bv64(0x7F800001),
                st.regs[1] == bv64(0x3FC00000),
            ),
            postcond=lambda e, r: r.regs[0] == bv64(0x7FC00001),
        ),
    )
    _expect_fail(
        "fcvtns_boundary_2p31_minus_half_must_saturate",
        lambda: verify_function(
            fn_fpc["snd66_fcvt_ovf"],
            ProofSpec(
                name="snd66_fcvt_ovf",
                precond=lambda st: st.regs[0] == bv64(0x41DFFFFFFFC00000),
                postcond=lambda e, r: r.regs[0] == bv64(0x80000000),
            ),
        ),
    )
    verify_function(
        fn_fpc["snd66_fcvt_ovf"],
        ProofSpec(
            name="snd66_fcvt_ovf_ok",
            precond=lambda st: st.regs[0] == bv64(0x41DFFFFFFFC00000),
            postcond=lambda e, r: r.regs[0] == bv64(0x7FFFFFFF),
        ),
    )
    n += 1
    # 67. Loop-invariant Store reduction in check_vacuity must resolve deep-store SAT
    #     and still fail closed on read-after-write UNSAT contradictions.
    def _setup_deep_stores(st: SymState) -> None:
        from aarch64_sem import bv64 as _b64

        base = _b64(0x10000000)
        st.regions.append(MemRegion("buf", base, _b64(128), writable=True))
        for off in range(0, 128, 8):
            st.mem = st.mem.store(base + _b64(off), _b64(0x42 + off), 8)

    from spec_api import load_le as _load_le

    vr67_sat = check_spec_vacuity(
        lp_fn,
        ProofSpec(
            name="bad_loop_step",
            setup=_setup_deep_stores,
            loops=[
                LoopInvariant(
                    label=lp_lbl,
                    invariant=lambda e, s: z3.And(
                        s.sp == e.sp - bv64(32),
                        _load_le(s.mem, s.sp, 8) == e.regs[19],
                        _load_le(s.mem, s.sp + bv64(8), 8) == e.regs[20],
                        z3.ULE(s.regs[0], bv64(10)),
                    ),
                    variant=lambda e, s: s.regs[0],
                    havoc_regs=(0,),
                    havoc_sp=True,
                )
            ],
        ),
    )
    assert (
        vr67_sat.entry_status == "sat"
        and vr67_sat.loop_statuses == [(lp_lbl, "sat")]
        and not vr67_sat.issues
    ), f"deep-store loop SAT failed: {vr67_sat}"
    vr67_unsat = check_spec_vacuity(
        lp_fn,
        ProofSpec(
            name="bad_loop_step",
            setup=_setup_deep_stores,
            loops=[
                LoopInvariant(
                    label=lp_lbl,
                    invariant=lambda e, s: z3.And(
                        s.sp == e.sp - bv64(32),
                        _load_le(s.mem, s.sp, 8) == e.regs[19],
                        _load_le(s.mem, bv64(0x10000000), 1) == z3.BitVecVal(0x99, 8),
                    ),
                    variant=lambda e, s: s.regs[0],
                    havoc_regs=(0,),
                    havoc_sp=True,
                )
            ],
        ),
    )
    assert any(iss.kind == "loop_inv_unsat" for iss in vr67_unsat.issues), (
        f"deep-store read-after-write contradiction missed: {vr67_unsat}"
    )
    n += 1
    # 68. Scalar-SIMD, fixed-point #fbits, and FJCVTZS (isa_neon_scalar.py):
    #     valid symbolic proofs must pass and wrong specifications must fail closed.
    nsc_s = td / "snd_neon_scalar.S"
    nsc_o = td / "snd_neon_scalar.o"
    nsc_s.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd68_fjcvtzs\n"
        "    fmov    d0, x0\n"
        "    fjcvtzs w0, d0\n"
        "    cset    x1, eq\n"
        "    orr     x0, x0, x1, lsl #32\n"
        "    ret\n"
        "FN_END snd68_fjcvtzs\n"
        "FN_BEGIN snd68_fix_rt\n"
        "    scvtf   d0, w0, #5\n"
        "    fcvtzs  w0, d0, #5\n"
        "    ret\n"
        "FN_END snd68_fix_rt\n"
        "FN_BEGIN snd68_sqadd_d\n"
        "    fmov    d0, x0\n"
        "    fmov    d1, x1\n"
        "    sqadd   d0, d0, d1\n"
        "    fmov    x0, d0\n"
        "    ret\n"
        "FN_END snd68_sqadd_d\n"
    )
    subprocess.run(
        [
            "clang", "-arch", "arm64", "-march=armv8.5-a+fp16",
            "-I", str(REPO_ROOT / "include"), "-c", str(nsc_s), "-o", str(nsc_o),
        ],
        check=True,
    )
    fn_nsc = load_object(nsc_o)
    # Exact -2^31 double -> 0x80000000 with Z=1; -0.0 -> 0 with Z=0.
    verify_function(
        fn_nsc["snd68_fjcvtzs"],
        ProofSpec(
            name="snd68_fjcvtzs_ok",
            precond=lambda st: z3.Or(
                st.regs[0] == bv64(0xC1E0000000000000),
                st.regs[0] == bv64(0x8000000000000000),
            ),
            postcond=lambda e, r: r.regs[0]
            == z3.If(
                e.regs[0] == bv64(0xC1E0000000000000),
                bv64(0x0000000180000000),
                bv64(0),
            ),
        ),
    )
    _expect_fail(
        "snd68_fjcvtzs_neg_zero_not_exact",
        lambda: verify_function(
            fn_nsc["snd68_fjcvtzs"],
            ProofSpec(
                name="snd68_fjcvtzs_bad",
                precond=lambda st: st.regs[0] == bv64(0x8000000000000000),
                postcond=lambda e, r: r.regs[0] == bv64(0x0000000100000000),
            ),
        ),
    )
    # 32-bit int -> f64 (#5) -> 32-bit int (#5) is exact round-trip for every 32-bit signed int.
    verify_function(
        fn_nsc["snd68_fix_rt"],
        ProofSpec(
            name="snd68_fix_rt_ok",
            postcond=lambda e, r: z3.Extract(31, 0, r.regs[0]) == z3.Extract(31, 0, e.regs[0]),
        ),
    )
    # Scalar SQADD D saturates SMAX + 1 -> SMAX (must not wrap to SMIN).
    verify_function(
        fn_nsc["snd68_sqadd_d"],
        ProofSpec(
            name="snd68_sqadd_d_ok",
            precond=lambda st: z3.And(
                st.regs[0] == bv64(0x7FFFFFFFFFFFFFFF),
                st.regs[1] == bv64(1),
            ),
            postcond=lambda e, r: r.regs[0] == bv64(0x7FFFFFFFFFFFFFFF),
        ),
    )
    _expect_fail(
        "snd68_sqadd_d_wrong_wrap",
        lambda: verify_function(
            fn_nsc["snd68_sqadd_d"],
            ProofSpec(
                name="snd68_sqadd_d_bad",
                precond=lambda st: z3.And(
                    st.regs[0] == bv64(0x7FFFFFFFFFFFFFFF),
                    st.regs[1] == bv64(1),
                ),
                postcond=lambda e, r: r.regs[0] == bv64(0x8000000000000000),
            ),
        ),
    )
    n += 1

    # 69. _sym_stack_gap_disj fast-path: accepts valid stack-gap disjointness, rejects overlap
    #     when offset exceeds stack guard gap or high_bound/low_bound permits wraparound.
    p69, l69, sp69 = z3.BitVecs("snd69_p snd69_l snd69_sp", 64)
    c69_ok = (
        z3.UGE(sp69, bv64(0x10000)),
        z3.ULE(sp69, bv64(0x7FFF00000000)),
        z3.UGE(p69, bv64(0x10000)),
        z3.ULE(p69, p69 + l69),
        z3.ULE(p69 + l69, bv64(0x7FFF00000000)),
        z3.Or(z3.ULE(p69 + l69, sp69 - bv64(256)), z3.UGE(p69, sp69)),
    )
    idx69_ok = aarch64_sem._build_disjoint_index(c69_ok, c69_ok)
    if not aarch64_sem._fast_interval_disjoint(p69, 8, sp69 - bv64(8), 8, idx69_ok):
        raise AssertionError("snd69: valid stack-gap disjointness must succeed in fast path")
    # Access p69+248 (len 8) exceeds gap of 248 bytes relative to sp69-8 (hits sp69-8 if l69=0).
    if aarch64_sem._fast_interval_disjoint(p69 + bv64(248), 8, sp69 - bv64(8), 8, idx69_ok):
        raise AssertionError("snd69: out-of-gap access must NOT be proved disjoint")
    # Without upper bound on p69+l69, p69+8 can wrap 64-bit space when p69 >= sp69.
    c69_nowrap = (
        z3.UGE(sp69, bv64(0x10000)),
        z3.ULE(sp69, bv64(0x7FFF00000000)),
        z3.UGE(p69, bv64(0x10000)),
        z3.ULE(p69, p69 + l69),
        z3.Or(z3.ULE(p69 + l69, sp69 - bv64(256)), z3.UGE(p69, sp69)),
    )
    idx69_nw = aarch64_sem._build_disjoint_index(c69_nowrap, c69_nowrap)
    if aarch64_sem._fast_interval_disjoint(p69, 8, sp69 - bv64(8), 8, idx69_nw):
        raise AssertionError("snd69: missing upper bound on p69 must NOT be proved disjoint")
    n += 1

    # 70. Wide QF_LIA/QF_NIA lowering: RotateRight, contig mask, disjoint bit-range, signed cmp,
    #     and symbolic UDiv/URem (including div-by-zero) must prove valid goals and reject bugs.
    x70, y70 = z3.BitVecs("snd70_x snd70_y", 64)
    rr_ok = z3.Implies(
        z3.BoolVal(True),
        z3.Extract(7, 0, z3.RotateRight(x70, 8)) == z3.Extract(15, 8, x70),
    )
    rr_bad = z3.Implies(
        z3.BoolVal(True),
        z3.Extract(7, 0, z3.RotateRight(x70, 8)) == z3.Extract(14, 7, x70),
    )
    if not spec_api._try_qflia_unsat(rr_ok, timeout_ms=300, wide=True):
        raise AssertionError("snd70: exact RotateRight slice must prove under wide=True")
    if spec_api._try_qflia_unsat(rr_bad, timeout_ms=300, wide=True):
        raise AssertionError("snd70: off-by-1 RotateRight slice must fail closed")
    # Overlapping bit-ranges (0xFF & x) | (0xF0 & y) must NOT be treated as addition.
    bor_bad = z3.Implies(
        z3.BoolVal(True),
        ((x70 & bv64(0xFF)) | (y70 & bv64(0xF0))) == ((x70 & bv64(0xFF)) + (y70 & bv64(0xF0))),
    )
    if spec_api._try_qflia_unsat(bor_bad, timeout_ms=300, wide=True):
        raise AssertionError("snd70: overlapping BOR must NOT be equated to addition")
    # Monotonicity bounds: (x | y) == 0 => x == 0 && y == 0; (x ^ y) == 0 => x == y (fail-closed).
    bor0_ok = z3.Implies((x70 | y70) == bv64(0), z3.And(x70 == bv64(0), y70 == bv64(0)))
    bor0_bad = z3.Implies((x70 | y70) == bv64(0), x70 == bv64(1))
    xor0_ok = z3.Implies((x70 ^ y70) == bv64(0), x70 == y70)
    xor0_bad = z3.Implies((x70 ^ y70) != bv64(0), x70 == y70)
    if not spec_api._try_qflia_unsat(bor0_ok, timeout_ms=300, wide=True):
        raise AssertionError("snd70: (x | y) == 0 => x == 0 && y == 0 must prove")
    if spec_api._try_qflia_unsat(bor0_bad, timeout_ms=300, wide=True):
        raise AssertionError("snd70: (x | y) == 0 => x == 1 must fail closed")
    if not spec_api._try_qflia_unsat(xor0_ok, timeout_ms=300, wide=True):
        raise AssertionError("snd70: (x ^ y) == 0 => x == y must prove")
    if spec_api._try_qflia_unsat(xor0_bad, timeout_ms=300, wide=True):
        raise AssertionError("snd70: (x ^ y) != 0 => x == y must fail closed")
    # Signed 256-bit comparison: -1 <s 0 is true, 0 <s -1 is false.
    s70 = z3.BitVec("snd70_s", 256)
    slt_bad = z3.Implies(s70 == z3.BitVecVal((1 << 256) - 1, 256), z3.BitVecVal(0, 256) < s70)
    if spec_api._try_qflia_unsat(slt_bad, timeout_ms=300, wide=True):
        raise AssertionError("snd70: 0 <s -1 (256-bit) must fail closed")
    # Symbolic UDiv/URem by zero must match SMT-LIB2 semantics (UDiv(x,0)=all1, URem(x,0)=x).
    div0_ok = z3.Implies(
        y70 == bv64(0),
        z3.And(z3.UDiv(x70, y70) == bv64((1 << 64) - 1), z3.URem(x70, y70) == x70),
    )
    div0_bad = z3.Implies(y70 == bv64(0), z3.UDiv(x70, y70) == bv64(0))
    if not spec_api._try_qflia_unsat(div0_ok, timeout_ms=300, allow_nia=True, wide=True):
        raise AssertionError("snd70: UDiv/URem by zero exact semantics must prove")
    if spec_api._try_qflia_unsat(div0_bad, timeout_ms=300, allow_nia=True, wide=True):
        raise AssertionError("snd70: UDiv(x,0)==0 must fail closed")
    n += 1

    # 71. _strip_dead_rodata_ites must strip provably-disjoint rodata ITEs and preserve reachable
    #     rodata ITEs when disjointness is not established.
    ro71 = z3.BitVec("snd71_ro", 64)
    ptr71 = z3.BitVec("snd71_ptr", 64)
    mem71 = z3.Array("snd71_mem", aarch64_sem.BV64, aarch64_sem.BV8)
    ro_arr71 = z3.Store(
        z3.Store(z3.K(aarch64_sem.BV64, z3.BitVecVal(0, 8)), ro71, z3.BitVecVal(0x42, 8)),
        ro71 + bv64(1),
        z3.BitVecVal(0x99, 8),
    )
    ite71 = z3.If(
        aarch64_sem._in_region(ptr71, 1, ro71, bv64(2)),
        z3.Select(ro_arr71, ptr71),
        z3.Select(mem71, ptr71),
    )
    c71_disj = (
        z3.UGE(ro71, bv64(0x10000)),
        z3.ULE(ro71, bv64(0x7FFF00000000)),
        z3.UGE(ptr71, bv64(0x10000)),
        z3.ULE(ptr71, bv64(0x7FFF00000000)),
        z3.Or(z3.ULE(ptr71 + bv64(1), ro71), z3.UGE(ptr71, ro71 + bv64(2))),
    )
    stripped71 = spec_api._strip_dead_rodata_ites(ite71, {ro71.get_id(): 2}, c71_disj, c71_disj)
    if not stripped71.eq(z3.Select(mem71, ptr71)):
        raise AssertionError("snd71: provably-disjoint rodata ITE should strip to mem select")
    c71_overlap = (
        z3.UGE(ro71, bv64(0x10000)),
        z3.ULE(ro71, bv64(0x7FFF00000000)),
        z3.UGE(ptr71, bv64(0x10000)),
        z3.ULE(ptr71, bv64(0x7FFF00000000)),
    )
    kept71 = spec_api._strip_dead_rodata_ites(ite71, {ro71.get_id(): 2}, c71_overlap, c71_overlap)
    if not kept71.eq(ite71):
        raise AssertionError("snd71: possibly-overlapping rodata ITE must NOT be stripped")
    n += 1

    # 72. COI hypothesis slicing in _try_monotone_fastpath must solve valid alignment goals under
    #     many unrelated & empty-var hypotheses and fail closed on invalid alignment goals.
    sp72 = z3.BitVec("snd72_sp", 64)
    noise72 = [z3.BitVec(f"snd72_n{i}", 64) == bv64(i) for i in range(12)]
    empty72 = [bv64(0) == bv64(0) for _ in range(4)]
    h72 = [z3.Extract(3, 0, sp72) == z3.BitVecVal(0, 4)] + noise72 + empty72
    ok72 = z3.Implies(z3.And(*h72), z3.Extract(3, 0, sp72 - bv64(64)) == z3.BitVecVal(0, 4))
    bad72 = z3.Implies(z3.And(*h72), z3.Extract(3, 0, sp72 - bv64(8)) == z3.BitVecVal(0, 4))
    if not spec_api._try_monotone_fastpath(ok72, "QF_BV"):
        raise AssertionError("snd72: valid COI alignment goal must prove")
    if spec_api._try_monotone_fastpath(bad72, "QF_BV"):
        raise AssertionError("snd72: invalid sp-8 alignment goal must fail closed")
    n += 1

    # 73. lower_portable_smt2: bit-exact Z3 equivalence for constant & symbolic RotateRight/Left
    #     (incl. inside ForAll) and pure SMT-LIB 2.6 emission on real ROR assembly.
    from smt2_cert import (
        audit_cert_dir, audit_smt2_script, extract_cert_archive, lower_portable_smt2,
    )

    for bw in (8, 32, 64):
        vx = z3.BitVec(f"snd73_x_{bw}", bw)
        vs = z3.BitVec(f"snd73_s_{bw}", bw)
        for expr_orig in (
            z3.RotateRight(vx, 3),
            z3.RotateLeft(vx, 5),
            z3.RotateRight(vx, 0),
            z3.RotateRight(vx, vs),
            z3.RotateLeft(vx, vs),
        ):
            expr_low = lower_portable_smt2(expr_orig)
            s73 = z3.SolverFor("QF_BV")
            s73.add(expr_orig != expr_low)
            assert s73.check() == z3.unsat, f"snd73: non-equivalent rotate lowering ({bw}b)"
            s73_emit = z3.SolverFor("QF_BV")
            s73_emit.add(z3.Not((expr_low ^ expr_low) == z3.BitVecVal(0, bw)))
            smt_out = f"(set-logic QF_BV)\n{s73_emit.to_smt2().strip()}\n"
            _, err73, _ = audit_smt2_script("rot.smt2", smt_out.encode("utf-8"))
            assert err73 is None, f"snd73: lowered rotate failed SMT-LIB2 audit: {err73}"
    # Quantified RotateRight inside ForAll lowers without breaking bound variables.
    qv73 = z3.BitVec("snd73_qv", 32)
    q_orig = z3.ForAll([qv73], z3.RotateRight(z3.RotateRight(qv73, 7), 25) == qv73)
    q_low = lower_portable_smt2(q_orig)
    sq73 = z3.SolverFor("AUFBV")
    sq73.add(z3.Not(q_low))
    assert sq73.check() == z3.unsat, "snd73: quantified RotateRight lowering must prove"
    # Real compiled ROR function emits 100% parseable, proof-object-verified SMT-LIB 2.6 certs.
    ror_s = td / "snd73_ror.S"
    ror_o = td / "snd73_ror.o"
    ror_s.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN snd73_ror_rt\n"
        "    ror     x0, x0, #13\n"
        "    ror     x0, x0, #51\n"
        "    ret\n"
        "FN_END snd73_ror_rt\n"
    )
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(ror_s), "-o", str(ror_o)],
        check=True,
    )
    ror_dir = td / "snd73_certs"
    n73 = verify_function(
        load_object(ror_o)["snd73_ror_rt"],
        ProofSpec(name="snd73_ror_rt", postcond=lambda e, r: r.regs[0] == e.regs[0]),
        emit_dir=ror_dir,
    )
    assert n73 >= 2
    for c73 in sorted(ror_dir.glob("*.smt2")):
        lg73, err73, notes73 = audit_smt2_script(c73.name, c73.read_bytes())
        assert err73 is None and lg73 == "QF_BV" and not notes73, f"snd73: {err73} {notes73}"
        check_smt2_file(c73)
    n += 1

    # 74. _logic_for UF/FP logic selection (QF_UFBV, QF_UFBVFP, AUFBVFP) + proof-object checks.
    uf74 = z3.Function("snd74_uf", z3.BitVecSort(64), z3.BitVecSort(64))
    x74, y74 = z3.BitVecs("snd74_x snd74_y", 64)
    fp74 = z3.FP("snd74_fp", z3.Float32())
    assert spec_api._logic_for([uf74(x74) == x74]) == "QF_UFBV"
    assert spec_api._logic_for([z3.And(uf74(x74) == x74, z3.fpIsZero(fp74))]) == "QF_UFBVFP"
    uf_dir = td / "snd74_uf_certs"
    n74 = verify_function(
        load_object(ror_o)["snd73_ror_rt"],
        ProofSpec(
            name="snd74_uf_fn",
            precond=lambda st: uf74(st.regs[0]) == st.regs[1],
            postcond=lambda e, r: uf74(r.regs[0]) == e.regs[1],
        ),
        emit_dir=uf_dir,
    )
    assert n74 >= 2
    uf_logics = set()
    for c74 in sorted(uf_dir.glob("*.smt2")):
        lg74, err74, _ = audit_smt2_script(c74.name, c74.read_bytes())
        assert err74 is None, f"snd74: {err74}"
        uf_logics.add(lg74)
        check_smt2_file(c74)
    assert "QF_UFBV" in uf_logics, f"snd74: expected QF_UFBV cert, got {uf_logics}"
    # AUFBVFP certificate with Store+ForAll must pass check_smt2_file (expand_select_store).
    aufbvfp_smt = td / "snd74_aufbvfp.smt2"
    aufbvfp_smt.write_text(
        "(set-logic AUFBVFP)\n"
        "(declare-fun m () (Array (_ BitVec 64) (_ FloatingPoint 8 24)))\n"
        "(declare-fun i () (_ BitVec 64))\n"
        "(declare-fun j () (_ BitVec 64))\n"
        "(declare-fun z () (_ FloatingPoint 8 24))\n"
        "(assert (forall ((k (_ BitVec 64))) (fp.isZero (select m k))))\n"
        "(assert (fp.isZero z))\n"
        "(assert (not (fp.isZero (select (store m j z) i))))\n"
        "(check-sat)\n"
    )
    check_smt2_file(aufbvfp_smt)
    n += 1

    # 75. Strict SMT-LIB 2.6 S-expression hygiene auditor rejects shortcuts & forbidden commands.
    bad_scripts = [
        ("not_true", "(set-logic QF_BV)\n(assert (not true))\n(check-sat)\n"),
        ("eq_tf", "(set-logic QF_BV)\n(assert (= true false))\n(check-sat)\n"),
        ("distinct_self", "(set-logic QF_BV)\n(declare-fun x () (_ BitVec 8))\n"
         "(assert (distinct x x))\n(check-sat)\n"),
        ("comment_checksat", "(set-logic QF_BV)\n(declare-fun x () (_ BitVec 8))\n"
         "(assert (not (= x x)))\n; (check-sat)\n"),
        ("push_cmd", "(set-logic QF_BV)\n(push 1)\n(declare-fun x () (_ BitVec 8))\n"
         "(assert (not (= x x)))\n(check-sat)\n"),
        ("reset_cmd", "(set-logic QF_BV)\n(reset)\n(check-sat)\n"),
        ("set_option", "(set-logic QF_BV)\n(set-option :produce-proofs false)\n"
         "(assert (not (= (_ bv0 8) (_ bv1 8))))\n(check-sat)\n"),
        ("dup_checksat", "(set-logic QF_BV)\n(assert (= (_ bv0 8) (_ bv1 8)))\n"
         "(check-sat)\n(check-sat)\n"),
        ("bad_logic", "(set-logic ALL)\n(assert (= (_ bv0 8) (_ bv1 8)))\n(check-sat)\n"),
        ("ext_rotr", "(set-logic QF_BV)\n(declare-fun x () (_ BitVec 64))\n"
         "(assert (not (= (ext_rotate_right x (_ bv1 64)) x)))\n(check-sat)\n"),
    ]
    for tag, body in bad_scripts:
        _, err75, _ = audit_smt2_script(f"{tag}.smt2", body.encode("utf-8"))
        assert err75 is not None, f"snd75: hygiene failed to reject {tag}"
        p75 = td / f"snd75_{tag}.smt2"
        p75.write_text(body)
        _expect_fail(f"snd75_check_{tag}", lambda p=p75: check_smt2_file(p))
    n += 1

    # 76. Fail-closed manifest & archive tamper rejection (missing manifest, version downgrade,
    #     filtered bundle_sha256 tamper, duplicate tar members, manifest-less archive).
    import gzip as _gzip
    import io as _io
    import json as _json
    import tarfile as _tarfile

    m76_dir = td / "snd76_certs"
    n76 = verify_function(
        load_object(ror_o)["snd73_ror_rt"],
        ProofSpec(name="snd73_ror_rt", postcond=lambda e, r: r.regs[0] == e.regs[0]),
        emit_dir=m76_dir,
    )
    build_cert_manifest(m76_dir, {"snd73_ror_rt": "a" * 64}, {"snd73_ror_rt": n76}, "5.4.1")
    m76_path = m76_dir / "manifest.json"
    orig_m76 = m76_path.read_text()
    # Missing manifest.json must be rejected by default!
    m76_path.unlink()
    _, _, errs76 = verify_cert_manifest(m76_dir)
    assert errs76, "snd76: missing manifest.json was NOT rejected"
    # Downgraded manifest version must NOT silently skip SHA-256 verification!
    bad_ver = _json.loads(orig_m76)
    bad_ver["version"] = "mako-smt2-cert-v1"
    m76_path.write_text(_json.dumps(bad_ver))
    _, _, errs76 = verify_cert_manifest(m76_dir)
    assert errs76, "snd76: downgraded manifest version was NOT rejected"
    # Tampered bundle_sha256 must be rejected EVEN under a filter!
    bad_bsha = _json.loads(orig_m76)
    bad_bsha["bundle_sha256"] = "0" * 64
    m76_path.write_text(_json.dumps(bad_bsha))
    _, _, errs76 = verify_cert_manifest(m76_dir, safe_flt="snd73_ror_rt")
    assert errs76, "snd76: tampered bundle_sha256 under filter was NOT rejected"
    m76_path.write_text(orig_m76)
    # Duplicate member in .tar.gz must be rejected by extract_cert_archive!
    dup_arc = td / "snd76_dup.tar.gz"
    tbuf = _io.BytesIO()
    with _tarfile.open(fileobj=tbuf, mode="w") as tf:
        for nm, data in [("manifest.json", orig_m76.encode()), ("manifest.json", b"{}")]:
            ti = _tarfile.TarInfo(nm)
            ti.size = len(data)
            tf.addfile(ti, _io.BytesIO(data))
    with _gzip.open(dup_arc, "wb") as gz:
        gz.write(tbuf.getvalue())
    (td / "snd76_out1").mkdir()
    _expect_fail(
        "snd76_dup_tar_member", lambda: extract_cert_archive(dup_arc, td / "snd76_out1")
    )
    # Manifest-less .tar.gz must be rejected by extract_cert_archive!
    noman_arc = td / "snd76_noman.tar.gz"
    first_c76 = sorted(m76_dir.glob("*.smt2"))[0]
    tbuf2 = _io.BytesIO()
    with _tarfile.open(fileobj=tbuf2, mode="w") as tf:
        raw_c = first_c76.read_bytes()
        ti = _tarfile.TarInfo(first_c76.name)
        ti.size = len(raw_c)
        tf.addfile(ti, _io.BytesIO(raw_c))
    with _gzip.open(noman_arc, "wb") as gz:
        gz.write(tbuf2.getvalue())
    (td / "snd76_out2").mkdir()
    _expect_fail(
        "snd76_missing_manifest_arc", lambda: extract_cert_archive(noman_arc, td / "snd76_out2")
    )
    n += 1

    # 77. Deterministic archive round-trip + audit_cert_dir across real mako functions spanning
    #     QF_BV, QF_UFBV, QF_AUFBV, and AUFBV (incl. ROR + UF + quantified loop proofs).
    import verify as _verify_mod

    if not spec_api.get_registry():
        _verify_mod._load_specs(REPO_ROOT / "proofs" / "specs")
    real_funcs = _verify_mod._collect_functions()
    real_specs = spec_api.get_registry()
    rt_names = ["mako_bswap64", "mako_adler32", "mako_rlp_encode_u64"]
    rt_dir = td / "snd77_rt"
    rt_digs: dict[str, str] = {}
    rt_obs: dict[str, int] = {}
    for idx77, rname in enumerate(rt_names):
        rt_obs[rname] = verify_function(real_funcs[rname], real_specs[rname], emit_dir=rt_dir)
        rt_digs[rname] = f"{idx77:064x}"
    build_cert_manifest(rt_dir, rt_digs, rt_obs, z3.get_version_string(), filtered=True)
    audit77 = audit_cert_dir(rt_dir)
    assert not audit77["errors"], f"snd77: audit errors: {audit77['errors']}"
    assert audit77["pure_smtlib26_files"] == audit77["total_files"], (
        f"snd77: expected 100% pure SMT-LIB 2.6, got {audit77}"
    )
    assert {"QF_BV", "QF_UFBV", "QF_AUFBV"} <= set(audit77["logics"].keys()), (
        f"snd77: expected QF_BV/QF_UFBV/QF_AUFBV logics, got {audit77['logics']}"
    )
    rt_arc1 = td / "snd77_1.tar.gz"
    rt_arc2 = td / "snd77_2.tar.gz"
    c1, rb1, rs1 = pack_cert_archive(rt_dir, rt_arc1)
    c2, rb2, rs2 = pack_cert_archive(rt_dir, rt_arc2)
    assert c1 == c2 == sum(rt_obs.values()) and rb1 == rb2 and rs1 == rs2, (
        "snd77: real-function certificate archive not bit-for-bit reproducible"
    )
    assert verify_cert_archive(rt_arc1, _check_smt2_dir, "", 1, False) == 0
    n += 1

    # 78. SymState.obj_format accurately drives Darwin Mach-O vs Linux ELF64 ABI specs, and
    #     forging obj_format="macho" on a Linux ELF64 sockaddr binary fails closed.
    import dataclasses as _dc78
    import subprocess as _sp78
    from obj_loader import load_object as _load_obj78

    inc78 = REPO_ROOT / "include"
    for rel78, fn78 in (
        ("src/utilities/net/udp.S", "mako_net_sockaddr_ipv4"),
        ("src/utilities/net/udp.S", "mako_net_sockaddr_parse"),
        ("src/utilities/io/ipc.S", "mako_ipc_build_sockaddr_un"),
    ):
        elf78_o = td / f"snd78_{fn78}.o"
        _sp78.check_call([
            "clang", "--target=aarch64-linux-gnu", "-Wa,-L", f"-I{inc78}",
            "-c", str(REPO_ROOT / rel78), "-o", str(elf78_o),
        ])
        elf_img = _load_obj78(elf78_o)[fn78]
        assert elf_img.obj_format == "elf"
        assert verify_function(real_funcs[fn78], real_specs[fn78]) > 0
        assert verify_function(elf_img, real_specs[fn78]) > 0
        forged = _dc78.replace(elf_img, obj_format="macho")
        _expect_fail(
            f"snd78_forged_macho_{fn78}",
            lambda f=forged, s=real_specs[fn78]: verify_function(f, s),
        )
    n += 1

    return n


def main() -> int:
    count = run_soundness_suite()
    print(f"test_soundness: PASS ({count} fail-closed soundness regression checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
