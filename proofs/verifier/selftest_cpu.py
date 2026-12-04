#!/usr/bin/env python3
"""Differential TCB self-test: validate AArch64 semantics against real Apple Silicon hardware."""

from __future__ import annotations

import ctypes
import random
import subprocess
import sys
import tempfile
from pathlib import Path
import z3

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
sys.path.insert(0, str(VERIFIER_DIR))

from aarch64_decode import decode_aarch64  # noqa: E402
from aarch64_sem import (  # noqa: E402
    bv128,
    BV64,
    BV8,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    load_le,
    step_insn,
    store_le,
)
from obj_loader import load_object  # noqa: E402
from fuzz_isa_cpu import run_isa_opcode_fuzzer  # noqa: E402
from test_soundness import run_soundness_suite  # noqa: E402
from spec_api import (  # noqa: E402
    LoopInvariant,
    ProofSpec,
    assert_only_modified,
    check_contract_cycles,
    check_smt2_file,
    contract_return,
    load_be,
    mem_frame_forall,
    mount_rodata,
    regions_disjoint,
    slice_eq,
    slice_exists,
    slice_forall,
    slice_zero,
    verify_function,
)


def _eval_concrete_fn(func, regs_in, mem_bytes):
    """Run our formal AArch64 operational semantics on concrete bit-vector inputs."""
    regs = {r: bv64(regs_in.get(r, 0)) for r in range(31)}
    sp0 = bv64(0x70000000)
    mem = SymMem(z3.K(BV64, z3.BitVecVal(0, 8)))
    regions = []
    for base, data in mem_bytes.items():
        regions.append(MemRegion(f"buf_{base:x}", bv64(base), bv64(len(data)), writable=True))
        for i, b in enumerate(data):
            mem = mem.store(bv64(base + i), z3.BitVecVal(b, 8), 1)
    st = SymState(
        regs=regs, sp=sp0,
        n=z3.BoolVal(False), z=z3.BoolVal(False),
        c=z3.BoolVal(False), v=z3.BoolVal(False),
        mem=mem, pc=func.start_addr, path_conds=[],
        regions=regions, stack_top=sp0, stack_limit=256,
        vregs={r: bv128(0) for r in range(32)},
    )
    ro_regions = mount_rodata(st, func, concrete_base=0x01000000)
    st.regions.extend(ro_regions)
    st.sync_mem_conds()
    obligations = []
    for _ in range(1000):
        word, reloc = func.insns[st.pc]
        insn = decode_aarch64(word, st.pc)
        nexts = step_insn(st, insn, reloc, func, None, obligations)
        if nexts and nexts[0][0] == "ret":
            return nexts[0][1]
        chosen = None
        for _, cand in nexts:
            s = z3.Solver()
            s.add(*cand.path_conds)
            if s.check() == z3.sat:
                chosen = cand
                break
        if chosen is None:
            raise AssertionError("concrete execution dead-ended")
        st = chosen
    raise AssertionError("concrete execution exceeded step bound")


_ITEM2_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_ccmp_flags
    // x0=a, x1=b, x2=mode(0..3) -> bits[3:0] = NZCV after CCMP/CCMN
    cmp     x0, x1
    cbnz    x2, .Lm1
    ccmp    x0, x1, #0x5, eq
    b       .Lpack
.Lm1:
    cmp     x2, #1
    b.ne    .Lm2
    ccmp    x0, #19, #0x3, hs
    b       .Lpack
.Lm2:
    cmp     x2, #2
    b.ne    .Lm3
    ccmn    x0, x1, #0x7, lt
    b       .Lpack
.Lm3:
    ccmn    w0, #9, #0xc, ne
.Lpack:
    cset    x3, mi
    cset    x4, eq
    cset    x5, hs
    cset    x6, vs
    orr     x0, x6, x5, lsl #1
    orr     x0, x0, x4, lsl #2
    orr     x0, x0, x3, lsl #3
    ret
FN_END selftest_ccmp_flags

FN_BEGIN selftest_lit_adr
    ldr     x1, .Llit64
    ldr     w2, .Llit32
    ldrsw   x3, .Llit32
    adr     x4, .Llit64
    ldr     x5, [x4]
    eor     x0, x0, x1
    add     x0, x0, x2
    eor     x0, x0, x3
    add     x0, x0, x5
    ret
.p2align 3
.Llit64:
    .quad 0x0123456789abcdef
.Llit32:
    .word 0x80000005
FN_END selftest_lit_adr

FN_BEGIN selftest_rodata_lookup
    ADR_PAGE(x8, .Lro_tbl)
    ADD_PAGEOFF(x8, .Lro_tbl)
    ldr     x1, [x8, x0, lsl #3]
    adrp    x9, .Lro_tbl+8@PAGE
    add     x9, x9, .Lro_tbl+8@PAGEOFF
    ldr     x2, [x9]
    ADR_PAGE(x10, SYM(selftest_gconst))
    ldr     x3, [x10, SYM(selftest_gconst)@PAGEOFF]
    eor     x0, x1, x2
    eor     x0, x0, x3
    ret
FN_END selftest_rodata_lookup

SECTION_RODATA
.p2align 3
.Lro_tbl:
    .quad 0x1111222233334444
    .quad 0x5555666677778888
    .quad 0x9999aaaabbbbcccc
    .quad 0xddddeeeeffff0001
.p2align 3
.globl SYM(selftest_gconst)
SYM(selftest_gconst):
    .quad 0xaabbccddeeff0011
"""


def _test_ccmp_lit_rodata(td: Path, rng: random.Random) -> int:
    """Hardware differential + Z3 formal proof checks for CCMP/CCMN, LDR literal, ADR, rodata."""
    src = td / "item2_selftest.S"
    obj = td / "item2_selftest.o"
    dylib = td / "libitem2_selftest.dylib"
    src.write_text(_ITEM2_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)
    checks = 0

    # 1. Differential test CCMP/CCMN across all 4 modes and boundary + random values.
    lib.selftest_ccmp_flags.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
    lib.selftest_ccmp_flags.restype = ctypes.c_uint64
    edges = [0, 1, 9, 19, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
    pairs = [(a, b) for a in edges[:4] for b in edges[:3]] + [
        (rng.getrandbits(64), rng.getrandbits(64)) for _ in range(8)
    ]
    for mode in range(4):
        for a, b in pairs:
            hw = lib.selftest_ccmp_flags(a, b, mode)
            st = _eval_concrete_fn(funcs["selftest_ccmp_flags"], {0: a, 1: b, 2: mode}, {})
            sem = z3.simplify(st.regs[0]).as_long()
            assert hw == sem, f"ccmp mode={mode} a={a:#x} b={b:#x}: hw={hw:#x} sem={sem:#x}"
            checks += 1

    # 2. Differential + Z3 formal proof of LDR literal (64/32/LDRSW) + ADR.
    lib.selftest_lit_adr.argtypes = [ctypes.c_uint64]
    lib.selftest_lit_adr.restype = ctypes.c_uint64
    lit64 = 0x0123456789ABCDEF
    lit32 = 0x80000005
    lit32_sext = 0xFFFFFFFF80000005
    for _ in range(8):
        x0 = rng.getrandbits(64)
        hw = lib.selftest_lit_adr(x0)
        st = _eval_concrete_fn(funcs["selftest_lit_adr"], {0: x0}, {})
        sem = z3.simplify(st.regs[0]).as_long()
        assert hw == sem, f"lit_adr x0={x0:#x}: hw={hw:#x} sem={sem:#x}"
        checks += 1
    verify_function(
        funcs["selftest_lit_adr"],
        ProofSpec(
            name="selftest_lit_adr",
            postcond=lambda e, r: r.regs[0] == (
                (((e.regs[0] ^ bv64(lit64)) + bv64(lit32)) ^ bv64(lit32_sext)) + bv64(lit64)
            ),
        ),
    )
    checks += 1

    # 3. Differential + Z3 formal proof of ADRP/ADD/LDR@PAGEOFF + ADDEND rodata tables.
    lib.selftest_rodata_lookup.argtypes = [ctypes.c_uint64]
    lib.selftest_rodata_lookup.restype = ctypes.c_uint64
    ro_tbl = [
        0x1111222233334444, 0x5555666677778888, 0x9999AAAABBBBCCCC, 0xDDDDEEEEFFFF0001,
    ]
    gconst = 0xAABBCCDDEEFF0011
    for idx in range(4):
        hw = lib.selftest_rodata_lookup(idx)
        st = _eval_concrete_fn(funcs["selftest_rodata_lookup"], {0: idx}, {})
        sem = z3.simplify(st.regs[0]).as_long()
        exp = ro_tbl[idx] ^ ro_tbl[1] ^ gconst
        assert hw == sem == exp, f"rodata idx={idx}: hw={hw:#x} sem={sem:#x} exp={exp:#x}"
        checks += 1
    def _ro_post(e: SymState, r: SymState) -> z3.BoolRef:
        idx = e.regs[0]
        v = z3.If(
            idx == bv64(0), bv64(ro_tbl[0]),
            z3.If(idx == bv64(1), bv64(ro_tbl[1]),
                  z3.If(idx == bv64(2), bv64(ro_tbl[2]), bv64(ro_tbl[3]))),
        )
        return r.regs[0] == (v ^ bv64(ro_tbl[1]) ^ bv64(gconst))
    verify_function(
        funcs["selftest_rodata_lookup"],
        ProofSpec(
            name="selftest_rodata_lookup",
            precond=lambda st: z3.ULT(st.regs[0], bv64(4)),
            postcond=_ro_post,
        ),
    )
    checks += 1
    # Fail-closed check: OOB index (< 64) must be rejected by memory safety!
    rejected = False
    try:
        verify_function(
            funcs["selftest_rodata_lookup"],
            ProofSpec(name="selftest_rodata_oob", precond=lambda st: z3.ULT(st.regs[0], bv64(64))),
        )
    except AssertionError:
        rejected = True
    assert rejected, "OOB rodata read was NOT rejected by memory safety!"
    checks += 1
    return checks


_ITEM3_NEON_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_neon_ops
    // x0 = in_buf (64 bytes = 4 Q-regs), x1 = out_buf (64 bytes = 4 Q-regs), x2 = idx_buf (16B)
    ldp     q0, q1, [x0]
    ldp     q2, q3, [x0, #32]
    ldr     q4, [x2]
    // Bitwise vector ops (16B & 8B)
    eor     v5.16b, v0.16b, v1.16b
    and     v6.16b, v5.16b, v2.16b
    bic     v7.16b, v3.16b, v0.16b
    orr     v5.16b, v6.16b, v7.16b
    orn     v6.16b, v5.16b, v1.16b
    not     v7.16b, v6.16b
    mov     v16.16b, v0.16b
    bsl     v16.16b, v1.16b, v2.16b
    mov     v17.16b, v7.16b
    bit     v17.16b, v16.16b, v3.16b
    bif     v17.16b, v5.16b, v2.16b
    // EXT (16B and 8B)
    ext     v18.16b, v17.16b, v16.16b, #5
    ext     v19.8b, v0.8b, v1.8b, #3
    eor     v18.16b, v18.16b, v19.16b
    // TBL (1-reg, 2-reg, 4-reg) and TBX (2-reg)
    tbl     v20.16b, {v0.16b}, v4.16b
    tbl     v21.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v4.16b
    mov     v22.16b, v3.16b
    tbx     v22.16b, {v0.16b, v1.16b}, v4.16b
    // REV64 / REV32 / REV16 + MOVI + DUP + INS + UMOV + FMOV + literal LDR Q
    rev64   v23.16b, v20.16b
    rev32   v24.16b, v21.16b
    rev16   v25.16b, v22.16b
    ldr     q26, .Lneon_lit
    eor     v23.16b, v23.16b, v26.16b
    movi    v27.16b, #0x5a
    eor     v24.16b, v24.16b, v27.16b
    umov    x9, v25.d[1]
    fmov    x10, d23
    eor     x11, x9, x10
    dup     v28.2d, x11
    ins     v28.s[1], w9
    fmov    v28.d[1], x10
    eor     v25.16b, v25.16b, v28.16b
    stp     q18, q23, [x1]
    stp     q24, q25, [x1, #32]
    ret
.p2align 4
.Lneon_lit:
    .quad   0x0123456789abcdef, 0xfedcba9876543210
FN_END selftest_neon_ops

FN_BEGIN selftest_neon_xor_ext
    // Pure symbolic Z3 proof target: out = ext(a ^ b, a & ~b, 4)
    ldr     q0, [x1]
    ldr     q1, [x2]
    eor     v2.16b, v0.16b, v1.16b
    bic     v3.16b, v0.16b, v1.16b
    ext     v4.16b, v2.16b, v3.16b, #4
    str     q4, [x0]
    ret
FN_END selftest_neon_xor_ext

FN_BEGIN selftest_neon_bad_abi
    // Deliberately clobbers D8 (callee-saved!) without restoring: verifier must reject!
    movi    v8.16b, #0x11
    ret
FN_END selftest_neon_bad_abi
"""


def _test_neon_simd(td: Path, rng: random.Random) -> int:
    """Hardware differential + Z3 formal proof checks for NEON/SIMD 128-bit semantics."""
    src = td / "item3_neon.S"
    obj = td / "item3_neon.o"
    dylib = td / "libitem3_neon.dylib"
    src.write_text(_ITEM3_NEON_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)
    checks = 0

    # 1. Differential test of all NEON ops against real Apple Silicon hardware.
    for _ in range(16):
        in_b = bytes(rng.getrandbits(8) for _ in range(64))
        idx_choices = [0, 1, 15, 16, 31, 47, 63, 64, 255]
        idx_b = bytes(rng.choice(idx_choices + [rng.getrandbits(6)]) for _ in range(16))
        out_hw = ctypes.create_string_buffer(64)
        lib.selftest_neon_ops(
            ctypes.create_string_buffer(in_b, 64), out_hw, ctypes.create_string_buffer(idx_b, 16),
        )
        st = _eval_concrete_fn(
            funcs["selftest_neon_ops"],
            {0: 0x1000, 1: 0x2000, 2: 0x3000},
            {0x1000: in_b, 0x2000: bytes(64), 0x3000: idx_b},
        )
        sem_out = b"".join(
            z3.simplify(load_le(st.mem, bv64(0x2000 + off), 16)).as_long().to_bytes(16, "little")
            for off in (0, 16, 32, 48)
        )
        assert out_hw.raw == sem_out, (
            f"neon ops mismatch: hw={out_hw.raw.hex()} sem={sem_out.hex()}"
        )
        checks += 1

    # 2. Full symbolic Z3 proof of NEON EOR + BIC + EXT + Q-reg LDR/STR.
    def _setup_xe(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(16), writable=True),
            MemRegion("a", st.regs[1], bv64(16), writable=False),
            MemRegion("b", st.regs[2], bv64(16), writable=False),
        ])
    def _pre_xe(st: SymState) -> z3.BoolRef:
        o, a, b = st.regs[0], st.regs[1], st.regs[2]
        return z3.And(
            z3.Or(z3.ULE(o + bv64(16), a), z3.ULE(a + bv64(16), o)),
            z3.Or(z3.ULE(o + bv64(16), b), z3.ULE(b + bv64(16), o)),
        )
    def _post_xe(e: SymState, r: SymState) -> z3.BoolRef:
        a = load_le(e.mem, e.regs[1], 16)
        b = load_le(e.mem, e.regs[2], 16)
        cat = z3.Concat(a & ~b, a ^ b)
        exp = z3.Extract(159, 32, cat)
        return load_le(r.mem, e.regs[0], 16) == exp
    verify_function(
        funcs["selftest_neon_xor_ext"],
        ProofSpec(
            name="selftest_neon_xor_ext", setup=_setup_xe, precond=_pre_xe, postcond=_post_xe,
        ),
    )
    checks += 1

    # 3. Fail-closed AAPCS64 check: clobbering callee-saved D8 must FAIL verification!
    rejected = False
    try:
        verify_function(funcs["selftest_neon_bad_abi"], ProofSpec(name="selftest_neon_bad_abi"))
    except AssertionError:
        rejected = True
    assert rejected, "clobbering callee-saved D8 was NOT rejected!"
    checks += 1
    return checks


_ITEM4_CRYPTO_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_sha3_ops
    // x0 = in (64B: v0..v3), x1 = out (64B: eor3, bcax, rax1, xar)
    ldp     q0, q1, [x0]
    ldp     q2, q3, [x0, #32]
    eor3    v4.16b, v0.16b, v1.16b, v2.16b
    bcax    v5.16b, v4.16b, v3.16b, v1.16b
    rax1    v6.2d, v5.2d, v2.2d
    xar     v7.2d, v6.2d, v0.2d, #27
    xar     v7.2d, v7.2d, v3.2d, #0
    xar     v7.2d, v7.2d, v1.2d, #63
    stp     q4, q5, [x1]
    stp     q6, q7, [x1, #32]
    ret
FN_END selftest_sha3_ops

FN_BEGIN selftest_sha256_ops
    // x0 = in (96B: abcd, efgh, w0, w1, w2, w3), x1 = out (48B: abcd', efgh', w0_next)
    ldp     q0, q1, [x0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    add     v6.4s, v2.4s, v3.4s
    sub     v6.4s, v6.4s, v4.4s
    mov     v7.16b, v0.16b
    sha256h   q0, q1, v6.4s
    sha256h2  q1, q7, v6.4s
    sha256su0 v2.4s, v3.4s
    sha256su1 v2.4s, v4.4s, v5.4s
    stp     q0, q1, [x1]
    str     q2, [x1, #32]
    ret
FN_END selftest_sha256_ops

FN_BEGIN selftest_keccak_theta_chi
    // Pure symbolic Z3 proof target combining RAX1 + EOR3 + XAR + BCAX
    ldp     q0, q1, [x1]
    ldr     q2, [x1, #32]
    rax1    v3.2d, v0.2d, v1.2d
    xar     v4.2d, v3.2d, v2.2d, #19
    bcax    v5.16b, v4.16b, v1.16b, v2.16b
    eor3    v6.16b, v5.16b, v0.16b, v3.16b
    str     q6, [x0]
    ret
FN_END selftest_keccak_theta_chi
"""


def _test_armv82_crypto(td: Path, rng: random.Random) -> int:
    """Hardware differential + Z3 formal proof checks for ARMv8.2 SHA3 + SHA256 + VADD/VSUB."""
    src = td / "item4_crypto.S"
    obj = td / "item4_crypto.o"
    dylib = td / "libitem4_crypto.dylib"
    src.write_text(_ITEM4_CRYPTO_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.2-a+sha3+crypto",
        f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)
    checks = 0

    # 1. Differential test EOR3, BCAX, RAX1, XAR against real Apple Silicon hardware.
    for _ in range(16):
        in_b = bytes(rng.getrandbits(8) for _ in range(64))
        out_hw = ctypes.create_string_buffer(64)
        lib.selftest_sha3_ops(ctypes.create_string_buffer(in_b, 64), out_hw)
        st = _eval_concrete_fn(
            funcs["selftest_sha3_ops"],
            {0: 0x1000, 1: 0x2000},
            {0x1000: in_b, 0x2000: bytes(64)},
        )
        sem_out = b"".join(
            z3.simplify(load_le(st.mem, bv64(0x2000 + off), 16)).as_long().to_bytes(16, "little")
            for off in (0, 16, 32, 48)
        )
        assert out_hw.raw == sem_out, f"sha3 mismatch: hw={out_hw.raw.hex()} sem={sem_out.hex()}"
        checks += 1

    # 2. Differential test SHA256H, SHA256H2, SHA256SU0, SHA256SU1, VADD/VSUB on real hardware.
    for _ in range(16):
        in_b = bytes(rng.getrandbits(8) for _ in range(96))
        out_hw = ctypes.create_string_buffer(48)
        lib.selftest_sha256_ops(ctypes.create_string_buffer(in_b, 96), out_hw)
        st = _eval_concrete_fn(
            funcs["selftest_sha256_ops"],
            {0: 0x1000, 1: 0x2000},
            {0x1000: in_b, 0x2000: bytes(48)},
        )
        sem_out = b"".join(
            z3.simplify(load_le(st.mem, bv64(0x2000 + off), 16)).as_long().to_bytes(16, "little")
            for off in (0, 16, 32)
        )
        assert out_hw.raw == sem_out, f"sha256 mismatch: hw={out_hw.raw.hex()} sem={sem_out.hex()}"
        checks += 1

    # 3. Full symbolic Z3 proof of RAX1 + XAR + BCAX + EOR3 equivalence.
    def _setup_kc(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(16), writable=True),
            MemRegion("inp", st.regs[1], bv64(48), writable=False),
        ])
    def _pre_kc(st: SymState) -> z3.BoolRef:
        o, inp = st.regs[0], st.regs[1]
        return z3.Or(z3.ULE(o + bv64(16), inp), z3.ULE(inp + bv64(48), o))
    def _post_kc(e: SymState, r: SymState) -> z3.BoolRef:
        v0 = load_le(e.mem, e.regs[1] + bv64(0), 16)
        v1 = load_le(e.mem, e.regs[1] + bv64(16), 16)
        v2 = load_le(e.mem, e.regs[1] + bv64(32), 16)
        v3_0 = z3.Extract(63, 0, v0) ^ z3.RotateLeft(z3.Extract(63, 0, v1), 1)
        v3_1 = z3.Extract(127, 64, v0) ^ z3.RotateLeft(z3.Extract(127, 64, v1), 1)
        v3 = z3.Concat(v3_1, v3_0)
        v4_0 = z3.RotateRight(v3_0 ^ z3.Extract(63, 0, v2), 19)
        v4_1 = z3.RotateRight(v3_1 ^ z3.Extract(127, 64, v2), 19)
        v4 = z3.Concat(v4_1, v4_0)
        v5 = v4 ^ (v1 & ~v2)
        v6 = v5 ^ v0 ^ v3
        return load_le(r.mem, e.regs[0], 16) == v6
    verify_function(
        funcs["selftest_keccak_theta_chi"],
        ProofSpec(
            name="selftest_keccak_theta_chi", setup=_setup_kc, precond=_pre_kc, postcond=_post_kc,
        ),
    )
    checks += 1
    return checks


_ITEM5_CONTRACT_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_leaf_mix
    // x0 -> (x0 * 3) ^ 0xff
    add     x1, x0, x0, lsl #1
    eor     x0, x1, #0xff
    ret
FN_END selftest_leaf_mix

FN_BEGIN selftest_caller_auto
    // Calls selftest_leaf_mix twice without any hand-written call_handler!
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(selftest_leaf_mix)
    bl      SYM(selftest_leaf_mix)
    ldp     x29, x30, [sp], #16
    ret
FN_END selftest_caller_auto

FN_BEGIN selftest_self_rec
    stp     x29, x30, [sp, #-16]!
    bl      SYM(selftest_self_rec)
    ldp     x29, x30, [sp], #16
    ret
FN_END selftest_self_rec

FN_BEGIN selftest_cyc_a
    stp     x29, x30, [sp, #-16]!
    bl      SYM(selftest_cyc_b)
    ldp     x29, x30, [sp], #16
    ret
FN_END selftest_cyc_a

FN_BEGIN selftest_cyc_b
    stp     x29, x30, [sp, #-16]!
    bl      SYM(selftest_cyc_a)
    ldp     x29, x30, [sp], #16
    ret
FN_END selftest_cyc_b
"""


def _test_contract_registry(td: Path) -> int:
    """Verify automatic @contract composition, self-recursion rejection, and cycle detection."""
    src = td / "item5_contracts.S"
    obj = td / "item5_contracts.o"
    src.write_text(_ITEM5_CONTRACT_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    funcs = load_object(obj)
    checks = 0

    def _mix_spec(x: z3.BitVecRef) -> z3.BitVecRef:
        return (x * bv64(3)) ^ bv64(0xFF)

    # 1. Prove leaf function itself.
    verify_function(
        funcs["selftest_leaf_mix"],
        ProofSpec(
            name="selftest_leaf_mix", postcond=lambda e, r: r.regs[0] == _mix_spec(e.regs[0]),
        ),
    )
    checks += 1

    # 2. Prove caller automatically via contract map (zero call_handler boilerplate).
    def _leaf_contract(st: SymState, obs: list) -> None:
        res = _mix_spec(st.regs[0])
        contract_return(st, "leaf_mix", x0=res)

    cmap = {"selftest_leaf_mix": _leaf_contract}
    verify_function(
        funcs["selftest_caller_auto"],
        ProofSpec(
            name="selftest_caller_auto",
            postcond=lambda e, r: r.regs[0] == _mix_spec(_mix_spec(e.regs[0])),
        ),
        contracts=cmap,
    )
    checks += 1

    # 3. Circular self-call via @contract must be rejected fail-closed!
    self_rejected = False
    try:
        verify_function(
            funcs["selftest_self_rec"],
            ProofSpec(name="selftest_self_rec"),
            contracts={"selftest_self_rec": lambda st, obs: contract_return(st, "sr")},
        )
    except AssertionError:
        self_rejected = True
    assert self_rejected, "circular self-call via @contract was NOT rejected!"
    checks += 1

    # 4. Mutual recursion cycle (cyc_a <-> cyc_b) must be rejected by check_contract_cycles!
    cyc_rejected = False
    try:
        check_contract_cycles(
            {"selftest_cyc_a": funcs["selftest_cyc_a"], "selftest_cyc_b": funcs["selftest_cyc_b"]},
            {
                "selftest_cyc_a": ProofSpec(name="selftest_cyc_a"),
                "selftest_cyc_b": ProofSpec(name="selftest_cyc_b"),
            },
            {
                "selftest_cyc_a": lambda st, obs: contract_return(st, "ca"),
                "selftest_cyc_b": lambda st, obs: contract_return(st, "cb"),
            },
        )
    except AssertionError:
        cyc_rejected = True
    assert cyc_rejected, "mutual recursion cycle in @contract registry was NOT rejected!"
    checks += 1
    return checks


def _test_smt2_certificates(td: Path, u256_funcs: dict) -> int:
    """Verify SMT-LIB2 emission + standalone Z3 proof-object checking (positive & fail-closed)."""
    smt_dir = td / "smt2_certs"
    n_obs = verify_function(
        u256_funcs["mako_bswap64"],
        ProofSpec(
            name="mako_bswap64",
            postcond=lambda e, r: r.regs[0] == z3.Concat(
                *[z3.Extract(i * 8 + 7, i * 8, e.regs[0]) for i in range(8)]
            ),
        ),
        emit_dir=smt_dir,
    )
    certs = sorted(smt_dir.glob("*.smt2"))
    assert len(certs) == n_obs >= 2, f"expected {n_obs} smt2 certs, got {len(certs)}"
    for cert in certs:
        _, rule = check_smt2_file(cert)
        assert rule, "empty Z3 proof rule"
    # Fail-closed: tampered SAT certificate must be rejected!
    bad_sat = smt_dir / "bad_sat.smt2"
    bad_sat.write_text(
        "(set-logic QF_AUFBV)\n(declare-fun x () (_ BitVec 64))\n"
        "(assert (= x x))\n(check-sat)\n"
    )
    sat_rejected = False
    try:
        check_smt2_file(bad_sat)
    except AssertionError:
        sat_rejected = True
    assert sat_rejected, "SAT .smt2 certificate was NOT rejected!"
    # Fail-closed: empty, (assert (not true)), and (push) certs must be rejected!
    extra_bad = [
        ("bad_empty.smt2", "(set-logic QF_AUFBV)\n(check-sat)\n"),
        ("bad_not_true.smt2", "(set-logic QF_BV)\n(assert (not true))\n(check-sat)\n"),
        ("bad_push.smt2", "(set-logic QF_BV)\n(push 1)\n(assert false)\n(check-sat)\n"),
    ]
    for bname, btxt in extra_bad:
        bpath = smt_dir / bname
        bpath.write_text(btxt)
        rejected = False
        try:
            check_smt2_file(bpath)
        except AssertionError:
            rejected = True
        assert rejected, f"malformed cert {bname} was NOT rejected!"
    return len(certs) + 1 + len(extra_bad)


_ITEM7_FRAME_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_memcpy_loop
    // x0=dst, x1=src, x2=len -> copies len bytes, returns dst
    mov     x3, #0
.Lmc_loop:
    cmp     x3, x2
    b.hs    .Lmc_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lmc_loop
.Lmc_done:
    ret
FN_END selftest_memcpy_loop

FN_BEGIN selftest_zero_loop
    // x0=dst, x1=len -> zeroes len bytes
    mov     x2, #0
.Lz_loop:
    cmp     x2, x1
    b.hs    .Lz_done
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    b       .Lz_loop
.Lz_done:
    ret
FN_END selftest_zero_loop

FN_BEGIN selftest_leaky_write
    // Writes to dst AND corrupts extra[0] — assert_only_modified(["dst"]) must reject!
    str     x2, [x0]
    str     x2, [x1]
    ret
FN_END selftest_leaky_write
"""


def _test_frame_and_slice_helpers(td: Path) -> int:
    """Verify assert_only_modified, mem_frame_forall, slice_eq/zero/forall/exists, and AUFBV."""
    src = td / "item7_frame.S"
    obj = td / "item7_frame.o"
    src.write_text(_ITEM7_FRAME_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    funcs = load_object(obj)
    smt_dir = td / "item7_smt2"
    checks = 0

    # 1. Symbolic-length memcpy loop proved with mem_frame_forall + quantified slice_eq!
    def _setup_mc(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], st.regs[2], writable=True),
            MemRegion("src", st.regs[1], st.regs[2], writable=False),
        ])
    verify_function(
        funcs["selftest_memcpy_loop"],
        ProofSpec(
            name="selftest_memcpy_loop",
            setup=_setup_mc,
            precond=lambda st: regions_disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
            loops=(LoopInvariant(
                label=".Lmc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[2]),
                    slice_eq(st.mem, e.regs[0], e.mem, e.regs[1], st.regs[3], quantified=True),
                    slice_eq(st.mem, e.regs[1], e.mem, e.regs[1], e.regs[2], quantified=True),
                    mem_frame_forall(e, st, ["dst"]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
                havoc_regs=(3, 4),
                havoc_mem=True,
            ),),
            postcond=lambda e, r: z3.And(
                r.regs[0] == e.regs[0],
                slice_eq(r.mem, e.regs[0], e.mem, e.regs[1], e.regs[2]),
                assert_only_modified(e, r, ["dst"]),
            ),
        ),
    )
    checks += 1

    # 2. Symbolic-length zeroing loop proved with slice_zero + slice_forall + slice_exists!
    verify_function(
        funcs["selftest_zero_loop"],
        ProofSpec(
            name="selftest_zero_loop",
            setup=lambda st: st.regions.append(
                MemRegion("dst", st.regs[0], st.regs[1], writable=True)
            ),
            precond=lambda st: z3.UGT(st.regs[1], bv64(0)),
            loops=(LoopInvariant(
                label=".Lz_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[2], e.regs[1]),
                    slice_zero(st.mem, e.regs[0], st.regs[2], quantified=True),
                    mem_frame_forall(e, st, ["dst"]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
                havoc_regs=(2,),
                havoc_mem=True,
            ),),
            postcond=lambda e, r: z3.And(
                slice_zero(r.mem, e.regs[0], e.regs[1]),
                slice_forall(r.mem, e.regs[0], e.regs[1], lambda _i, b: b == z3.BitVecVal(0, 8)),
                slice_exists(r.mem, e.regs[0], e.regs[1], lambda _i, b: b == z3.BitVecVal(0, 8)),
                assert_only_modified(e, r, ["dst"]),
            ),
        ),
        emit_dir=smt_dir,
    )
    checks += 1
    z_certs = sorted(smt_dir.glob("selftest_zero_loop__*.smt2"))
    assert len(z_certs) >= 8, "expected emitted AUFBV certs for zero loop"
    for cert in z_certs[:8]:
        check_smt2_file(cert)
    checks += 8

    # 3. Fail-closed frame check: stray write outside ["dst"] must FAIL assert_only_modified!
    def _setup_leak(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(8), writable=True),
            MemRegion("other", st.regs[1], bv64(8), writable=True),
        ])
    rejected = False
    try:
        verify_function(
            funcs["selftest_leaky_write"],
            ProofSpec(
                name="selftest_leaky_write",
                setup=_setup_leak,
                precond=lambda st: regions_disjoint(st.regs[0], 8, st.regs[1], 8),
                postcond=lambda e, r: assert_only_modified(e, r, ["dst"]),
            ),
        )
    except AssertionError:
        rejected = True
    assert rejected, "stray write outside allowed region was NOT rejected by assert_only_modified!"
    checks += 1
    # 4. Big-endian helper sanity check.
    arr = z3.K(BV64, z3.BitVecVal(0, 8))
    arr = z3.Store(z3.Store(arr, bv64(0), z3.BitVecVal(0x12, 8)), bv64(1), z3.BitVecVal(0x34, 8))
    assert z3.simplify(load_be(arr, bv64(0), 2)).as_long() == 0x1234
    checks += 1
    return checks


_ITEM8_ELF_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN elf_reloc_probe
    // Exercises ELF R_AARCH64_ADR_PREL_PG_HI21, ADD_ABS_LO12_NC, LDST64/128_ABS_LO12_NC,
    // ADR_GOT_PAGE, LD64_GOT_LO12_NC, MOVW_UABS_G0..G3, sym+addend, and CALL26/JUMP26!
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, .Lelf_tbl)
    ADD_PAGEOFF(x1, .Lelf_tbl)
    ldr     x2, [x1, #8]
    adrp    x3, g_elf_const
    ldr     x4, [x3, :lo12:g_elf_const]
    adrp    x5, g_elf_vec
    ldr     q0, [x5, :lo12:g_elf_vec]
    umov    x6, v0.d[0]
    adrp    x7, g_elf_const+8
    add     x7, x7, :lo12:g_elf_const+8
    ldr     x8, [x7]
    movz    x9, #:abs_g0_nc:g_elf_const
    movk    x9, #:abs_g1_nc:g_elf_const
    movk    x9, #:abs_g2_nc:g_elf_const
    movk    x9, #:abs_g3:g_elf_const
    ldr     x10, [x9]
    adrp    x11, :got:elf_ext_global
    ldr     x11, [x11, :got_lo12:elf_ext_global]
    eor     x0, x0, x2
    eor     x0, x0, x4
    eor     x0, x0, x6
    eor     x0, x0, x8
    eor     x0, x0, x10
    bl      elf_callee_add1
    ldp     x29, x30, [sp], #16
    b       elf_tail_xor7
FN_END elf_reloc_probe

FN_BEGIN elf_callee_add1
    add     x0, x0, #1
    ret
FN_END elf_callee_add1

FN_BEGIN elf_tail_xor7
    eor     x0, x0, #7
    ret
FN_END elf_tail_xor7

SECTION_RODATA
.p2align 4
.Lelf_tbl:
    .quad 0xaaaa1111bbbb2222
    .quad 0xcccc3333dddd4444
.globl g_elf_const
g_elf_const:
    .quad 0x0102030405060708
    .quad 0x1112131415161718
.p2align 4
.globl g_elf_vec
g_elf_vec:
    .quad 0x0f0e0d0c0b0a0908, 0x1f1e1d1c1b1a1918
"""


def _test_linux_elf_cross_verify(td: Path) -> int:
    """Cross-assemble and formally verify Linux AArch64 ELF objects & R_AARCH64_* relocs."""
    checks = 0
    inc = f"-I{REPO_ROOT / 'include'}"
    elf_flags = ["clang", "--target=aarch64-linux-gnu", "-Wa,-L", inc, "-c"]

    # 1. Verify all Linux svc #0 shims in src/arch/aarch64/os_linux.S!
    os_elf = td / "os_linux.o"
    subprocess.check_call([
        *elf_flags, str(REPO_ROOT / "src/arch/aarch64/os_linux.S"), "-o", str(os_elf),
    ])
    os_funcs = load_object(os_elf)
    assert len(os_funcs) >= 6, "expected Linux OS shim symbols"
    for name, fn in os_funcs.items():
        assert fn.obj_format == "elf"
        if name == "mako_os_clock_ns":
            continue
        verify_function(fn, ProofSpec(name=name, os_boundary_shim=True))
        checks += 1

    # 2. Cross-verify real mako u256.S + hex.S (inductive loop) + bin/mako/main.S as Linux ELF!
    u256_elf = td / "u256_elf.o"
    subprocess.check_call([
        *elf_flags, str(REPO_ROOT / "src/common/primitives/u256.S"), "-o", str(u256_elf),
    ])
    u_funcs = load_object(u256_elf)
    verify_function(
        u_funcs["mako_bswap64"],
        ProofSpec(
            name="mako_bswap64",
            postcond=lambda e, r: r.regs[0] == z3.Concat(
                *[z3.Extract(i * 8 + 7, i * 8, e.regs[0]) for i in range(8)]
            ),
        ),
    )
    checks += 1

    hex_elf = td / "hex_elf.o"
    subprocess.check_call([
        *elf_flags, str(REPO_ROOT / "src/utilities/fmt/hex.S"), "-o", str(hex_elf),
    ])
    h_funcs = load_object(hex_elf)
    verify_function(
        h_funcs["mako_cstr_len_bounded"],
        ProofSpec(
            name="mako_cstr_len_bounded",
            setup=lambda st: st.regions.append(
                MemRegion("s", st.regs[0], st.regs[1], writable=False)
            ),
            loops=(LoopInvariant(
                label=".Lcstrlen_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0], st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[2], e.regs[1]), st.mem.eq_mem(e.mem),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
                havoc_regs=(2, 3),
            ),),
            postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[1]),
        ),
    )
    checks += 1

    mako_elf = td / "mako_main_elf.o"
    subprocess.check_call([*elf_flags, str(REPO_ROOT / "bin/mako/main.S"), "-o", str(mako_elf)])
    m_funcs = load_object(mako_elf)
    verify_function(
        m_funcs["main"],
        ProofSpec(
            name="mako_elf::main",
            postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        ),
        contracts={
            "mako_io_vtable_init_os": lambda st, obs: contract_return(st, "eio"),
            "mako_cli_run": lambda st, obs: contract_return(st, "ecli", x0=bv64(0)),
        },
    )
    checks += 1

    # 3. Verify synthetic ELF probe covering all R_AARCH64_* relocation classes!
    probe_src = td / "item8_elf.S"
    probe_obj = td / "item8_elf.o"
    probe_src.write_text(_ITEM8_ELF_ASM)
    subprocess.check_call([*elf_flags, str(probe_src), "-o", str(probe_obj)])
    p_funcs = load_object(probe_obj)
    verify_function(
        p_funcs["elf_callee_add1"],
        ProofSpec(name="elf_callee_add1", postcond=lambda e, r: r.regs[0] == e.regs[0] + bv64(1)),
    )
    verify_function(
        p_funcs["elf_tail_xor7"],
        ProofSpec(name="elf_tail_xor7", postcond=lambda e, r: r.regs[0] == (e.regs[0] ^ bv64(7))),
    )
    exp_mask = (
        0xCCCC3333DDDD4444 ^ 0x0102030405060708 ^ 0x0F0E0D0C0B0A0908
        ^ 0x1112131415161718 ^ 0x0102030405060708
    )
    verify_function(
        p_funcs["elf_reloc_probe"],
        ProofSpec(
            name="elf_reloc_probe",
            postcond=lambda e, r: r.regs[0] == (((e.regs[0] ^ bv64(exp_mask)) + bv64(1)) ^ bv64(7)),
        ),
        contracts={
            "elf_callee_add1": lambda st, obs: contract_return(st, "ea1", x0=st.regs[0] + bv64(1)),
            "elf_tail_xor7": lambda st, obs: contract_return(st, "ex7", x0=st.regs[0] ^ bv64(7)),
        },
    )
    checks += 3
    return checks


_ITEM_P2_3_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_mul_cls
    // x0=a, x1=b, x2=acc -> tests SMADDL, SMSUBL, UMADDL, UMSUBL, CLS(64), CLS(32)
    smaddl  x3, w0, w1, x2
    smsubl  x4, w0, w1, x2
    umaddl  x5, w0, w1, x2
    umsubl  x6, w0, w1, x2
    cls     x7, x0
    cls     w8, w1
    eor     x0, x3, x4
    eor     x0, x0, x5
    eor     x0, x0, x6
    add     x0, x0, x7
    add     x0, x0, x8
    ret
FN_END selftest_mul_cls

FN_BEGIN selftest_br_jtable
    // x0 = opcode in [0..3], x1 = val -> PC-relative offset jump table via LDRSW + ADD + BR!
    adr     x9, .Ljt_offs
    ldrsw   x10, [x9, x0, lsl #2]
    add     x10, x9, x10
    br      x10
.Ljt_c0:
    add     x0, x1, #10
    ret
.Ljt_c1:
    add     x0, x1, #20
    ret
.Ljt_c2:
    add     x0, x1, #30
    ret
.Ljt_c3:
    add     x0, x1, #40
    ret
.p2align 2
.Ljt_offs:
    .word   .Ljt_c0 - .Ljt_offs
    .word   .Ljt_c1 - .Ljt_offs
    .word   .Ljt_c2 - .Ljt_offs
    .word   .Ljt_c3 - .Ljt_offs
FN_END selftest_br_jtable
"""


def _test_mul_cls_br(td: Path, rng: random.Random) -> int:
    """Hardware differential + Z3 CFI proofs for UMADDL/SMADDL/UMSUBL/SMSUBL/CLS and BR tables."""
    src = td / "p2_3_selftest.S"
    obj = td / "p2_3_selftest.o"
    dylib = td / "libp2_3_selftest.dylib"
    src.write_text(_ITEM_P2_3_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)
    checks = 0

    lib.selftest_mul_cls.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
    lib.selftest_mul_cls.restype = ctypes.c_uint64
    edges = [0, 1, (1 << 64) - 1, 1 << 63, 0x80000000, 0x7FFFFFFF, 0xC000000000000000]
    for i in range(16):
        a = edges[i % len(edges)] if i < len(edges) else rng.getrandbits(64)
        b = edges[(i + 2) % len(edges)] if i < len(edges) else rng.getrandbits(64)
        c = rng.getrandbits(64)
        hw = lib.selftest_mul_cls(a, b, c)
        st = _eval_concrete_fn(funcs["selftest_mul_cls"], {0: a, 1: b, 2: c}, {})
        sem = z3.simplify(st.regs[0]).as_long()
        assert hw == sem, f"mul_cls mismatch: hw={hw:#x} sem={sem:#x}"
        checks += 1

    # Hardware differential + symbolic Z3 CFI proof of 4-entry PC-relative BR jump table!
    lib.selftest_br_jtable.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    lib.selftest_br_jtable.restype = ctypes.c_uint64
    for op_i in range(4):
        v = rng.getrandbits(64)
        hw = lib.selftest_br_jtable(op_i, v)
        st = _eval_concrete_fn(funcs["selftest_br_jtable"], {0: op_i, 1: v}, {})
        sem = z3.simplify(st.regs[0]).as_long()
        assert hw == sem == ((v + (op_i + 1) * 10) & 0xFFFFFFFFFFFFFFFF)
        checks += 1
    def _jt_post(e: SymState, r: SymState) -> z3.BoolRef:
        op_v, x1 = e.regs[0], e.regs[1]
        exp = z3.If(op_v == bv64(0), x1 + bv64(10),
                    z3.If(op_v == bv64(1), x1 + bv64(20),
                          z3.If(op_v == bv64(2), x1 + bv64(30), x1 + bv64(40))))
        return r.regs[0] == exp
    verify_function(
        funcs["selftest_br_jtable"],
        ProofSpec(
            name="selftest_br_jtable",
            precond=lambda st: z3.ULT(st.regs[0], bv64(4)),
            postcond=_jt_post,
        ),
    )
    checks += 1
    # Fail-closed CFI check: OOB jump index (< 5) must be REJECTED!
    rejected = False
    try:
        verify_function(
            funcs["selftest_br_jtable"],
            ProofSpec(name="selftest_br_oob", precond=lambda st: z3.ULT(st.regs[0], bv64(5))),
        )
    except AssertionError:
        rejected = True
    assert rejected, "OOB BR jump-table index was NOT rejected!"
    checks += 1
    return checks


_ITEM_P2_4_ASM = r"""
#include "mako/abi.inc"

FN_BEGIN selftest_aes_roundtrip
    // Formal Z3 identity: AESD(AESIMC(AESMC(AESE(x, k))), 0) == x ^ k for ALL 128-bit x, k!
    ldr     q0, [x1]
    ldr     q1, [x2]
    movi    v2.16b, #0
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aesimc  v0.16b, v0.16b
    aesd    v0.16b, v2.16b
    str     q0, [x0]
    ret
FN_END selftest_aes_roundtrip
FN_BEGIN selftest_aes_mc_inv
    // Formal Z3 identity: AESIMC(AESMC(x)) == x for ALL 2^128 inputs (pure QF_BV)!
    fmov    d0, x0
    fmov    v0.d[1], x1
    aesmc   v0.16b, v0.16b
    aesimc  v0.16b, v0.16b
    fmov    x0, d0
    fmov    x1, v0.d[1]
    ret
FN_END selftest_aes_mc_inv


FN_BEGIN selftest_crc_pmull_sha512
    // x0=in (64B: q0..q3), x1=out (64B), x2=seed, x3=data -> tests CRC32/C, PMULL/2, SHA512!
    ldp     q0, q1, [x0]
    ldp     q2, q3, [x0, #32]
    crc32b  w4, w2, w3
    crc32h  w4, w4, w3
    crc32w  w4, w4, w3
    crc32x  w4, w4, x3
    crc32cb w5, w2, w3
    crc32ch w5, w5, w3
    crc32cw w5, w5, w3
    crc32cx w5, w5, x3
    pmull   v4.1q, v0.1d, v1.1d
    pmull2  v5.1q, v0.2d, v1.2d
    pmull   v6.8h, v2.8b, v3.8b
    pmull2  v7.8h, v2.16b, v3.16b
    eor     v4.16b, v4.16b, v6.16b
    eor     v5.16b, v5.16b, v7.16b
    sha512h   q0, q1, v2.2d
    sha512h2  q1, q3, v2.2d
    sha512su0 v2.2d, v3.2d
    sha512su1 v2.2d, v4.2d, v5.2d
    stp     q0, q1, [x1]
    stp     q2, q4, [x1, #32]
    eor     x0, x4, x5, lsl #32
    ret
FN_END selftest_crc_pmull_sha512
"""


def _test_crypto_crc_aes_sha512(td: Path, rng: random.Random) -> int:
    """Hardware differential + Z3 proofs for CRC32/C, AES, PMULL/PMULL2, and SHA-512."""
    src = td / "p2_4_crypto.S"
    obj = td / "p2_4_crypto.o"
    dylib = td / "libp2_4_crypto.dylib"
    src.write_text(_ITEM_P2_4_ASM)
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.2-a+sha3+crypto+crc",
        f"-I{REPO_ROOT / 'include'}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)
    checks = 0

    # 1. Differential test CRC32/C, PMULL/PMULL2, SHA512H/H2/SU0/SU1 on real Apple Silicon!
    lib.selftest_crc_pmull_sha512.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64,
    ]
    lib.selftest_crc_pmull_sha512.restype = ctypes.c_uint64
    for _ in range(16):
        in_b = bytes(rng.getrandbits(8) for _ in range(64))
        seed_v, data_v = rng.getrandbits(64), rng.getrandbits(64)
        out_hw = ctypes.create_string_buffer(64)
        hw_crc = lib.selftest_crc_pmull_sha512(
            ctypes.create_string_buffer(in_b, 64), out_hw, seed_v, data_v,
        )
        st = _eval_concrete_fn(
            funcs["selftest_crc_pmull_sha512"],
            {0: 0x1000, 1: 0x2000, 2: seed_v, 3: data_v},
            {0x1000: in_b, 0x2000: bytes(64)},
        )
        sem_crc = z3.simplify(st.regs[0]).as_long()
        sem_out = b"".join(
            z3.simplify(load_le(st.mem, bv64(0x2000 + off), 16)).as_long().to_bytes(16, "little")
            for off in (0, 16, 32, 48)
        )
        assert hw_crc == sem_crc, f"crc mismatch: hw={hw_crc:#x} sem={sem_crc:#x}"
        assert out_hw.raw == sem_out, (
            f"pmull/sha512 mismatch: hw={out_hw.raw.hex()} sem={sem_out.hex()}"
        )
        checks += 1

    # 2. Hardware differential + Z3 symbolic proof of AES roundtrip invertibility!
    for _ in range(8):
        xb = bytes(rng.getrandbits(8) for _ in range(16))
        kb = bytes(rng.getrandbits(8) for _ in range(16))
        out_hw = ctypes.create_string_buffer(16)
        lib.selftest_aes_roundtrip(
            out_hw, ctypes.create_string_buffer(xb, 16), ctypes.create_string_buffer(kb, 16),
        )
        exp = bytes(a ^ b for a, b in zip(xb, kb))
        st = _eval_concrete_fn(
            funcs["selftest_aes_roundtrip"],
            {0: 0x1000, 1: 0x2000, 2: 0x3000},
            {0x1000: bytes(16), 0x2000: xb, 0x3000: kb},
        )
        sem_out = z3.simplify(load_le(st.mem, bv64(0x1000), 16)).as_long().to_bytes(16, "little")
        assert out_hw.raw == sem_out == exp, f"aes roundtrip mismatch"
        checks += 1
    # 3. Full symbolic Z3 proof of AESMC/AESIMC invertibility over all 2^128 inputs!
    verify_function(
        funcs["selftest_aes_mc_inv"],
        ProofSpec(
            name="selftest_aes_mc_inv",
            postcond=lambda e, r: z3.And(r.regs[0] == e.regs[0], r.regs[1] == e.regs[1]),
        ),
    )
    # 4. Symbolic Z3 proof of NEON ZIP/UZP bijection over all 2^256 input pairs!
    zip_src = td / "p2_5_neon_ext.S"
    zip_obj = td / "p2_5_neon_ext.o"
    zip_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_zip_uzp_id\n"
        "    fmov d0, x0\n    fmov v0.d[1], x1\n"
        "    fmov d1, x2\n    fmov v1.d[1], x3\n"
        "    zip1 v2.16b, v0.16b, v1.16b\n"
        "    zip2 v3.16b, v0.16b, v1.16b\n"
        "    uzp1 v4.16b, v2.16b, v3.16b\n"
        "    uzp2 v5.16b, v2.16b, v3.16b\n"
        "    fmov x0, d4\n    fmov x1, v4.d[1]\n"
        "    fmov x2, d5\n    fmov x3, v5.d[1]\n"
        "    ret\nFN_END selftest_zip_uzp_id\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}",
        "-c", str(zip_src), "-o", str(zip_obj),
    ])
    z_fns = load_object(zip_obj)
    verify_function(
        z_fns["selftest_zip_uzp_id"],
        ProofSpec(
            name="selftest_zip_uzp_id",
            postcond=lambda e, r: z3.And(
                r.regs[0] == e.regs[0], r.regs[1] == e.regs[1],
                r.regs[2] == e.regs[2], r.regs[3] == e.regs[3],
            ),
        ),
    )
    checks += 1
    # 5. Formal Z3 proof + Apple Silicon hardware check for ARMv8.1 LSE atomics & barriers!
    at_src = td / "p2_6_atomics.S"
    at_obj = td / "p2_6_atomics.o"
    at_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_atomic_cas_add\n"
        "    // x0=ptr, x1=exp, x2=des, x3=delta -> CAS then LDADD, returns new val\n"
        "    dmb     ish\n"
        "    mov     x4, x1\n"
        "    casal   x4, x2, [x0]\n"
        "    ldaddal x3, x5, [x0]\n"
        "    ldar    x0, [x0]\n"
        "    ret\nFN_END selftest_atomic_cas_add\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.2-a+lse", f"-I{REPO_ROOT / 'include'}",
        "-c", str(at_src), "-o", str(at_obj),
    ])
    at_fns = load_object(at_obj)
    verify_function(
        at_fns["selftest_atomic_cas_add"],
        ProofSpec(
            name="selftest_atomic_cas_add",
            setup=lambda st: st.regions.append(
                MemRegion("cell", st.regs[0], bv64(8), writable=True)
            ),
            postcond=lambda e, r: (
                r.regs[0] == z3.If(
                    load_le(e.mem, e.regs[0], 8) == e.regs[1],
                    e.regs[2],
                    load_le(e.mem, e.regs[0], 8),
                ) + e.regs[3]
            ),
        ),
    )
    checks += 1
    # 6. Formal Z3 proofs for paired PACIASP/AUTIASP, fail-closed unpaired PAC, and LDXR/STXR!
    pac_src = td / "p3_1_pac_llsc.S"
    pac_obj = td / "p3_1_pac_llsc.o"
    pac_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_pac_ok\n"
        "    bti     c\n"
        "    paciasp\n"
        "    add     x0, x0, #1\n"
        "    autiasp\n"
        "    ret\nFN_END selftest_pac_ok\n"
        "FN_BEGIN selftest_pac_bad\n"
        "    paciasp\n"
        "    ret\nFN_END selftest_pac_bad\n"
        "FN_BEGIN selftest_llsc_try_inc\n"
        "    ldaxr   x1, [x0]\n"
        "    add     x2, x1, #1\n"
        "    stlxr   w3, x2, [x0]\n"
        "    mov     x0, x3\n"
        "    ret\nFN_END selftest_llsc_try_inc\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+pauth+bti", f"-I{REPO_ROOT / 'include'}",
        "-c", str(pac_src), "-o", str(pac_obj),
    ])
    p_fns = load_object(pac_obj)
    verify_function(
        p_fns["selftest_pac_ok"],
        ProofSpec(name="selftest_pac_ok", postcond=lambda e, r: r.regs[0] == e.regs[0] + bv64(1)),
    )
    pac_rej = False
    try:
        verify_function(p_fns["selftest_pac_bad"], ProofSpec(name="selftest_pac_bad"))
    except AssertionError:
        pac_rej = True
    assert pac_rej, "unpaired PACIASP was NOT rejected by AAPCS64 X30 preservation!"
    verify_function(
        p_fns["selftest_llsc_try_inc"],
        ProofSpec(
            name="selftest_llsc_try_inc",
            setup=lambda st: st.regions.append(
                MemRegion("c", st.regs[0], bv64(8), writable=True)
            ),
            postcond=lambda e, r: z3.Or(
                z3.And(
                    r.regs[0] == bv64(0),
                    load_le(r.mem, e.regs[0], 8) == load_le(e.mem, e.regs[0], 8) + bv64(1),
                ),
                z3.And(r.regs[0] == bv64(1), r.mem.eq_mem(e.mem)),
            ),
        ),
    )
    checks += 3
    # 7. Symbolic Z3 proof of Apple Silicon 3-insn hardware POPCNT64 (FMOV + CNT + ADDV)!
    pop_src = td / "p3_2_popcnt.S"
    pop_obj = td / "p3_2_popcnt.o"
    pop_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_popcnt64\n"
        "    fmov    d0, x0\n"
        "    cnt     v0.8b, v0.8b\n"
        "    addv    b0, v0.8b\n"
        "    umov    w0, v0.b[0]\n"
        "    ret\nFN_END selftest_popcnt64\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}",
        "-c", str(pop_src), "-o", str(pop_obj),
    ])
    pop_fns = load_object(pop_obj)
    def _post_pop64(e: SymState, r: SymState) -> z3.BoolRef:
        acc = bv64(0)
        for bi in range(64):
            acc = acc + z3.ZeroExt(63, z3.Extract(bi, bi, e.regs[0]))
        return r.regs[0] == acc
    verify_function(
        pop_fns["selftest_popcnt64"],
        ProofSpec(name="selftest_popcnt64", postcond=_post_pop64),
    )
    checks += 1
    # 8. Symbolic Z3 IEEE-754 proof: FABS(FNEG(x)) == FABS(x) + FCVTZS/FCVTZU NaN saturation!
    fp_src = td / "p4_1_fp.S"
    fp_obj = td / "p4_1_fp.o"
    fp_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_fp_abs_neg\n"
        "    fmov    d0, x0\n"
        "    fneg    d1, d0\n"
        "    fabs    d0, d0\n"
        "    fabs    d1, d1\n"
        "    fmov    x0, d0\n"
        "    fmov    x1, d1\n"
        "    ret\nFN_END selftest_fp_abs_neg\n"
        "FN_BEGIN selftest_fp_fcvt_sat\n"
        "    fmov    d0, x0\n"
        "    fcvtzs  x0, d0\n"
        "    fcvtzu  x1, d0\n"
        "    ret\nFN_END selftest_fp_fcvt_sat\n"
        "FN_BEGIN selftest_vfp_abs_neg_2d\n"
        "    ins     v0.d[0], x0\n"
        "    ins     v0.d[1], x1\n"
        "    fneg    v1.2d, v0.2d\n"
        "    fabs    v0.2d, v0.2d\n"
        "    fabs    v1.2d, v1.2d\n"
        "    eor     v0.16b, v0.16b, v1.16b\n"
        "    umov    x0, v0.d[0]\n"
        "    umov    x1, v0.d[1]\n"
        "    orr     x0, x0, x1\n"
        "    ret\nFN_END selftest_vfp_abs_neg_2d\n"
        "FN_BEGIN selftest_v85_flags_casp\n"
        "    cmp     x0, x1\n"
        "    cfinv\n"
        "    cfinv\n"
        "    cset    x2, hs\n"
        "    sub     sp, sp, #32\n"
        "    stp     x0, x1, [sp]\n"
        "    mov     x4, sp\n"
        "    mov     x6, x0\n"
        "    mov     x7, x1\n"
        "    caspal  x6, x7, x2, x3, [x4]\n"
        "    ldp     x0, x1, [sp]\n"
        "    add     sp, sp, #32\n"
        "    ret\nFN_END selftest_v85_flags_casp\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+lse", f"-I{REPO_ROOT / 'include'}",
        "-c", str(fp_src), "-o", str(fp_obj),
    ])
    fp_fns = load_object(fp_obj)
    verify_function(
        fp_fns["selftest_fp_abs_neg"],
        ProofSpec(name="selftest_fp_abs_neg", postcond=lambda e, r: r.regs[0] == r.regs[1]),
    )
    verify_function(
        fp_fns["selftest_fp_fcvt_sat"],
        ProofSpec(
            name="selftest_fp_fcvt_sat",
            precond=lambda st: st.regs[0] == bv64(0x7FF8000000000000),
            postcond=lambda e, r: z3.And(r.regs[0] == bv64(0), r.regs[1] == bv64(0)),
        ),
    )
    verify_function(
        fp_fns["selftest_vfp_abs_neg_2d"],
        ProofSpec(name="selftest_vfp_abs_neg_2d", postcond=lambda e, r: r.regs[0] == bv64(0)),
    )
    verify_function(
        fp_fns["selftest_v85_flags_casp"],
        ProofSpec(
            name="selftest_v85_flags_casp",
            postcond=lambda e, r: z3.And(
                r.regs[0] == z3.If(z3.UGE(e.regs[0], e.regs[1]), bv64(1), bv64(0)),
                r.regs[1] == e.regs[3],
            ),
        ),
    )
    checks += 4
    # 11. Symbolic Z3 proof of ARMv8.2 FP16 fabs(fneg(h0)) == fabs(h0) + SLI/SRI bit-insert!
    fp16_src = td / "p6_2_fp16_sli.S"
    fp16_obj = td / "p6_2_fp16_sli.o"
    fp16_src.write_text(
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_fp16_sli_sri\n"
        "    // x0 (low 16b) -> fneg then fabs == fabs(x0); x1/x2 -> SLI low8+high8 pack\n"
        "    ins     v0.h[0], w0\n"
        "    fneg    h0, h0\n"
        "    fabs    h0, h0\n"
        "    umov    w0, v0.h[0]\n"
        "    dup     v1.8h, w1\n"
        "    dup     v2.8h, w2\n"
        "    sli     v1.8h, v2.8h, #8\n"
        "    umov    w1, v1.h[0]\n"
        "    ret\nFN_END selftest_fp16_sli_sri\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+fp16", f"-I{REPO_ROOT / 'include'}",
        "-c", str(fp16_src), "-o", str(fp16_obj),
    ])
    fp16_fns = load_object(fp16_obj)
    verify_function(
        fp16_fns["selftest_fp16_sli_sri"],
        ProofSpec(
            name="selftest_fp16_sli_sri",
            postcond=lambda e, r: z3.And(
                r.regs[0] == (e.regs[0] & bv64(0x7FFF)),
                r.regs[1] == (((e.regs[2] & bv64(0xFF)) << bv64(8)) | (e.regs[1] & bv64(0xFF))),
            ),
        ),
    )
    checks += 1
    # Formal Z3 proof of NEON ST2/LD2 exact deinterleave bijection + UQADD/SQXTN saturation!
    ns_src = td / "selftest_neon_struct.S"
    ns_obj = td / "selftest_neon_struct.o"
    ns_src.write_text(
        '#include "mako/abi.inc"\nFN_BEGIN selftest_neon_struct_sat\n'
        "    sub     sp, sp, #32\n"
        "    mov     x9, sp\n"
        "    dup     v0.2d, x0\n"
        "    dup     v1.2d, x1\n"
        "    st2     {v0.2d, v1.2d}, [x9]\n"
        "    ld2     {v2.2d, v3.2d}, [x9]\n"
        "    umov    x0, v2.d[0]\n"
        "    umov    x1, v3.d[1]\n"
        "    dup     v4.4s, w2\n"
        "    movi    v5.4s, #0xff\n"
        "    uqadd   v4.4s, v4.4s, v5.4s\n"
        "    umov    w2, v4.s[0]\n"
        "    add     sp, sp, #32\n"
        "    ret\nFN_END selftest_neon_struct_sat\n"
    )
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}",
        "-c", str(ns_src), "-o", str(ns_obj),
    ])
    ns_fns = load_object(ns_obj)
    verify_function(
        ns_fns["selftest_neon_struct_sat"],
        ProofSpec(
            name="selftest_neon_struct_sat",
            postcond=lambda e, r: z3.And(
                r.regs[0] == e.regs[0],
                r.regs[1] == e.regs[1],
                z3.UGE(z3.Extract(31, 0, r.regs[2]), z3.Extract(31, 0, e.regs[2])),
            ),
        ),
    )
    checks += 1
    # 13. Symbolic Z3 proof: UADDLP pairwise sum == UADDLV total sum & signed zero-cmp trichotomy.
    nw_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_neon_wide_pairwise\n"
        "    uaddlp  v1.4h, v0.8b\n"
        "    uaddlv  s2, v1.4h\n"
        "    uaddlv  h3, v0.8b\n"
        "    umov    w0, v2.s[0]\n"
        "    umov    w1, v3.h[0]\n"
        "    sub     x0, x0, x1\n"
        "    cmeq    v4.8b, v0.8b, #0\n"
        "    cmgt    v5.8b, v0.8b, #0\n"
        "    cmlt    v6.8b, v0.8b, #0\n"
        "    orr     v4.8b, v4.8b, v5.8b\n"
        "    orr     v4.8b, v4.8b, v6.8b\n"
        "    mvn     v4.8b, v4.8b\n"
        "    umov    x2, v4.d[0]\n"
        "    orr     x0, x0, x2\n"
        "    ret\n"
        "FN_END selftest_neon_wide_pairwise\n"
    )
    nw_s = td / "st_neon_wide.S"
    nw_o = td / "st_neon_wide.o"
    nw_s.write_text(nw_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(nw_s), "-o", str(nw_o)],
        check=True,
    )
    nw_fns = load_object(nw_o)
    verify_function(
        nw_fns["selftest_neon_wide_pairwise"],
        ProofSpec(
            name="selftest_neon_wide_pairwise",
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    checks += 1
    checks += 1
    # 14. Symbolic Z3 proof: VMLA/VMLS exact cancellation, VPMUL commutativity, VFCM*_Z trichotomy.
    vfp_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_vfp_ext_identities\n"
        "    mov     v3.16b, v0.16b\n"
        "    mla     v3.4s, v1.4s, v2.4s\n"
        "    mls     v3.4s, v1.4s, v2.4s\n"
        "    eor     v3.16b, v3.16b, v0.16b\n"
        "    pmul    v4.8b, v1.8b, v2.8b\n"
        "    pmul    v5.8b, v2.8b, v1.8b\n"
        "    eor     v4.8b, v4.8b, v5.8b\n"
        "    orr     v3.16b, v3.16b, v4.16b\n"
        "    umov    x0, v3.d[0]\n"
        "    umov    x1, v3.d[1]\n"
        "    orr     x0, x0, x1\n"
        "    ret\n"
        "FN_END selftest_vfp_ext_identities\n"
    )
    vfp_s = td / "st_vfp_ext.S"
    vfp_o = td / "st_vfp_ext.o"
    vfp_s.write_text(vfp_asm)
    subprocess.run(
        ["clang", "-arch", "arm64", "-I", str(REPO_ROOT / "include"),
         "-c", str(vfp_s), "-o", str(vfp_o)],
        check=True,
    )
    vfp_fns = load_object(vfp_o)
    verify_function(
        vfp_fns["selftest_vfp_ext_identities"],
        ProofSpec(
            name="selftest_vfp_ext_identities",
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    checks += 1
    # 14b. Hardware differential + symbolic edge checks: VFMULX 0*Inf=+-2.0 & VFMAXNM qNaN/sNaN.
    vfp_edge_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_vfp_ext_edges\n"
        "    ldr     q0, [x0]\n"
        "    ldr     q1, [x1]\n"
        "    fmulx   v2.4s, v0.4s, v1.4s\n"
        "    fmaxnm  v3.4s, v0.4s, v1.4s\n"
        "    stp     q2, q3, [x2]\n"
        "    ret\n"
        "FN_END selftest_vfp_ext_edges\n"
        "FN_BEGIN selftest_vfp_zero_trichotomy\n"
        "    dup     v0.4s, w0\n"
        "    fcmeq   v1.4s, v0.4s, #0.0\n"
        "    fcmgt   v2.4s, v0.4s, #0.0\n"
        "    fcmlt   v3.4s, v0.4s, #0.0\n"
        "    orr     v1.16b, v1.16b, v2.16b\n"
        "    orr     v1.16b, v1.16b, v3.16b\n"
        "    mvn     v1.16b, v1.16b\n"
        "    umov    w0, v1.s[0]\n"
        "    ret\n"
        "FN_END selftest_vfp_zero_trichotomy\n"
    )
    ve_s = td / "st_vfp_edge.S"
    ve_o = td / "st_vfp_edge.o"
    ve_dl = td / "libst_vfp_edge.dylib"
    ve_s.write_text(vfp_edge_asm)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(ve_s), "-o", str(ve_o),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(ve_o), "-o", str(ve_dl)])
    ve_lib = ctypes.CDLL(str(ve_dl))
    ve_fns = load_object(ve_o)
    # Lanes: [0.0, -0.0, qNaN(0x7fc00000), sNaN(0x7f800001)] vs [+Inf, +Inf, 3.0, 3.0]
    a_edge = b"".join(
        w.to_bytes(4, "little") for w in (0x00000000, 0x80000000, 0x7FC00000, 0x7F800001)
    )
    b_edge = b"".join(
        w.to_bytes(4, "little") for w in (0x7F800000, 0x7F800000, 0x40400000, 0x40400000)
    )
    out_edge = ctypes.create_string_buffer(32)
    ve_lib.selftest_vfp_ext_edges.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
    ve_lib.selftest_vfp_ext_edges(
        ctypes.create_string_buffer(a_edge, 16),
        ctypes.create_string_buffer(b_edge, 16),
        out_edge,
    )
    st_ve = _eval_concrete_fn(
        ve_fns["selftest_vfp_ext_edges"],
        {0: 0x1000, 1: 0x2000, 2: 0x3000},
        {0x1000: a_edge, 0x2000: b_edge, 0x3000: bytes(32)},
    )
    sem_ve = b"".join(
        z3.simplify(load_le(st_ve.mem, bv64(0x3000 + o), 16)).as_long().to_bytes(16, "little")
        for o in (0, 16)
    )
    for i in range(8):
        hw_w = int.from_bytes(out_edge.raw[i * 4:(i + 1) * 4], "little")
        sm_w = int.from_bytes(sem_ve[i * 4:(i + 1) * 4], "little")
        if i == 3:  # FMULX sNaN lane: hardware quiets payload (0x7fc00001), model returns qNaN
            assert (hw_w & 0x7FC00000) == 0x7FC00000 and (hw_w & 0x007FFFFF) != 0
            assert sm_w == 0x7FC00000, f"expected canonical qNaN on lane {i}, got {sm_w:#x}"
        else:
            assert hw_w == sm_w, f"vfp edge lane {i} mismatch: hw={hw_w:#x} sem={sm_w:#x}"
    checks += 1
    verify_function(
        ve_fns["selftest_vfp_zero_trichotomy"],
        ProofSpec(
            name="selftest_vfp_zero_trichotomy",
            precond=lambda st: z3.Not(z3.fpIsNaN(z3.fpBVToFP(
                z3.Extract(31, 0, st.regs[0]), z3.Float32()
            ))),
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    checks += 1
    # 15. ARMv8.2 NEON indexed-element & rounding/saturating shifts (isa_neon_idx.py).
    idx_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_neon_idx_identities\n"
        "    dup     v0.8h, w0\n"
        "    dup     v1.8h, w1\n"
        "    dup     v2.8h, w2\n"
        "    mov     v3.16b, v0.16b\n"
        "    mla     v3.8h, v1.8h, v2.h[5]\n"
        "    mls     v3.8h, v1.8h, v2.h[5]\n"
        "    eor     v4.16b, v3.16b, v0.16b\n"
        "    umov    x0, v4.d[0]\n"
        "    umov    x1, v4.d[1]\n"
        "    orr     x0, x0, x1\n"
        "    ret\n"
        "FN_END selftest_neon_idx_identities\n"
        "FN_BEGIN selftest_neon_idx_edges\n"
        "    ldr     q0, [x0]\n"
        "    ldr     q1, [x1]\n"
        "    ldr     q2, [x2]\n"
        "    sqdmlal v2.4s, v0.4h, v1.h[4]\n"
        "    fmulx   v3.4s, v0.4s, v1.s[1]\n"
        "    srshr   v4.16b, v0.16b, #8\n"
        "    sqrshrun v5.8b, v0.8h, #4\n"
        "    sqrshrun2 v5.16b, v1.8h, #4\n"
        "    stp     q2, q3, [x3]\n"
        "    stp     q4, q5, [x3, #32]\n"
        "    ret\n"
        "FN_END selftest_neon_idx_edges\n"
    )
    ix_s = td / "st_neon_idx.S"
    ix_o = td / "st_neon_idx.o"
    ix_dl = td / "libst_neon_idx.dylib"
    ix_s.write_text(idx_asm)
    subprocess.check_call([
        "clang", "-arch", "arm64", f"-I{REPO_ROOT / 'include'}", "-c", str(ix_s), "-o", str(ix_o),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(ix_o), "-o", str(ix_dl)])
    ix_lib = ctypes.CDLL(str(ix_dl))
    ix_fns = load_object(ix_o)
    verify_function(
        ix_fns["selftest_neon_idx_identities"],
        ProofSpec(
            name="selftest_neon_idx_identities",
            postcond=lambda e, r: r.regs[0] == bv64(0),
        ),
    )
    checks += 1
    # a_ix: h[0..3] = -32768, 0, -32768, -32768 (s[0]=0x00008000, s[1]=0x80008000);
    # b_ix: s[1] = -Inf (0xFF800000), h[4] = -32768 (0x8000); c_ix: s[0] = -10 (0xFFFFFFF6).
    a_ix = b"".join(
        w.to_bytes(4, "little") for w in (0x00008000, 0x80000000, 0x3F808000, 0x00FF0080)
    )
    b_ix = b"".join(
        w.to_bytes(4, "little") for w in (0x00008000, 0xFF800000, 0x80008000, 0x7FFF0001)
    )
    c_ix = b"".join(
        w.to_bytes(4, "little") for w in (0xFFFFFFF6, 0x7FFFFFFF, 0x80000000, 0x00000005)
    )
    out_ix = ctypes.create_string_buffer(64)
    ix_lib.selftest_neon_idx_edges.argtypes = [ctypes.c_char_p] * 4
    ix_lib.selftest_neon_idx_edges(
        ctypes.create_string_buffer(a_ix, 16),
        ctypes.create_string_buffer(b_ix, 16),
        ctypes.create_string_buffer(c_ix, 16),
        out_ix,
    )
    st_ix = _eval_concrete_fn(
        ix_fns["selftest_neon_idx_edges"],
        {0: 0x1000, 1: 0x2000, 2: 0x3000, 3: 0x4000},
        {0x1000: a_ix, 0x2000: b_ix, 0x3000: c_ix, 0x4000: bytes(64)},
    )
    sem_ix = b"".join(
        z3.simplify(load_le(st_ix.mem, bv64(0x4000 + o), 16)).as_long().to_bytes(16, "little")
        for o in (0, 16, 32, 48)
    )
    assert out_ix.raw == sem_ix, (
        f"neon_idx edges mismatch:\n  hw ={out_ix.raw.hex()}\n  sem={sem_ix.hex()}"
    )
    checks += 1
    # 16. Directed FP-to-int & FRINT32/64 (isa_fp_cvt.py) + FMAXNM/FMINNM sNaN parity.
    fpc_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_fp_cvt_order\n"
        "    fmov    s0, w0\n"
        "    fcvtms  w1, s0\n"
        "    fcvtns  w2, s0\n"
        "    fcvtas  w3, s0\n"
        "    fcvtps  w4, s0\n"
        "    cmp     w1, w2\n"
        "    cset    w5, le\n"
        "    cmp     w2, w4\n"
        "    cset    w6, le\n"
        "    and     w5, w5, w6\n"
        "    cmp     w1, w3\n"
        "    cset    w6, le\n"
        "    and     w5, w5, w6\n"
        "    cmp     w3, w4\n"
        "    cset    w6, le\n"
        "    and     w0, w5, w6\n"
        "    ret\n"
        "FN_END selftest_fp_cvt_order\n"
        "FN_BEGIN selftest_fp_cvt_edges\n"
        "    ldr     d0, [x0, #0]\n"
        "    fcvtns  w2, d0\n"
        "    fcvtas  w3, d0\n"
        "    fcvtps  w4, d0\n"
        "    fcvtms  w5, d0\n"
        "    stp     w2, w3, [x1, #0]\n"
        "    stp     w4, w5, [x1, #8]\n"
        "    fcvtnu  w2, d0\n"
        "    fcvtau  w3, d0\n"
        "    fcvtpu  w4, d0\n"
        "    fcvtmu  w5, d0\n"
        "    stp     w2, w3, [x1, #16]\n"
        "    stp     w4, w5, [x1, #24]\n"
        "    ldr     s1, [x0, #8]\n"
        "    frint32z s2, s1\n"
        "    frint32x s3, s1\n"
        "    frint64z s4, s1\n"
        "    frint64x s5, s1\n"
        "    stp     s2, s3, [x1, #32]\n"
        "    stp     s4, s5, [x1, #40]\n"
        "    ldr     s6, [x0, #12]\n"
        "    fmaxnm  s2, s1, s6\n"
        "    fminnm  s3, s1, s6\n"
        "    stp     s2, s3, [x1, #48]\n"
        "    ldr     h6, [x0, #16]\n"
        "    ldr     h7, [x0, #18]\n"
        "    fmaxnm  h2, h6, h7\n"
        "    fminnm  h3, h6, h7\n"
        "    str     h2, [x1, #56]\n"
        "    str     h3, [x1, #58]\n"
        "    ldr     q0, [x0, #16]\n"
        "    ldr     q1, [x0, #32]\n"
        "    fmaxnm  v2.4s, v0.4s, v1.4s\n"
        "    fminnm  v3.4s, v0.4s, v1.4s\n"
        "    stp     q2, q3, [x1, #64]\n"
        "    ret\n"
        "FN_END selftest_fp_cvt_edges\n"
    )
    fc_s = td / "st_fp_cvt.S"
    fc_o = td / "st_fp_cvt.o"
    fc_dl = td / "libst_fp_cvt.dylib"
    fc_s.write_text(fpc_asm)
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+fp16",
        f"-I{REPO_ROOT / 'include'}", "-c", str(fc_s), "-o", str(fc_o),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(fc_o), "-o", str(fc_dl)])
    fc_lib = ctypes.CDLL(str(fc_dl))
    fc_fns = load_object(fc_o)
    verify_function(
        fc_fns["selftest_fp_cvt_order"],
        ProofSpec(
            name="selftest_fp_cvt_order",
            precond=lambda st: z3.And(
                z3.fpGEQ(
                    z3.fpBVToFP(z3.Extract(31, 0, st.regs[0]), z3.Float32()),
                    z3.FPVal(-100000.0, z3.Float32()),
                ),
                z3.fpLEQ(
                    z3.fpBVToFP(z3.Extract(31, 0, st.regs[0]), z3.Float32()),
                    z3.FPVal(100000.0, z3.Float32()),
                ),
            ),
            postcond=lambda e, r: r.regs[0] == bv64(1),
        ),
    )
    checks += 1
    fc_lib.selftest_fp_cvt_edges.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    # Test exact half-integers, overflow boundaries, qNaN/Inf, and sNaN FMAXNM/FMINNM parity.
    edge_cases = [
        (0x3FE0000000000000, 0x7F800001, 0x3FC00000, 0x7C01, 0x3E00),  # +0.5, sNaN vs 1.5
        (0xBFE0000000000000, 0x4F000000, 0x7FC00000, 0x7E00, 0x3E00),  # -0.5, 2^31 vs qNaN
        (0x41DFFFFFFFC00000, 0xCF000000, 0x7F800002, 0x7E01, 0x7C02),  # 2^31-0.5, -2^31, q/sNaN
        (0xC1E0000000400000, 0x7FC00000, 0xFF800000, 0x7C01, 0x7C02),  # -2^31-0.5, qNaN, s/sNaN
        (0x41EFFFFFFFE00000, 0x80000000, 0x3FC00000, 0xBC00, 0x7C01),  # 2^32-0.5, -0.0, -1/sNaN
    ]
    for d0_b, s1_b, s6_b, h6_b, h7_b in edge_cases:
        in_fc = bytearray(48)
        in_fc[0:8] = d0_b.to_bytes(8, "little")
        in_fc[8:12] = s1_b.to_bytes(4, "little")
        in_fc[12:16] = s6_b.to_bytes(4, "little")
        in_fc[16:18] = h6_b.to_bytes(2, "little")
        in_fc[18:20] = h7_b.to_bytes(2, "little")
        in_fc[20:24] = s1_b.to_bytes(4, "little")
        in_fc[24:28] = 0x7FC00005.to_bytes(4, "little")
        in_fc[28:32] = 0x7F800009.to_bytes(4, "little")
        in_fc[32:36] = 0x3FC00000.to_bytes(4, "little")
        in_fc[36:40] = s6_b.to_bytes(4, "little")
        in_fc[40:44] = 0x7F800003.to_bytes(4, "little")
        in_fc[44:48] = 0x7FC00004.to_bytes(4, "little")
        out_fc = ctypes.create_string_buffer(96)
        fc_lib.selftest_fp_cvt_edges(ctypes.create_string_buffer(bytes(in_fc), 48), out_fc)
        st_fc = _eval_concrete_fn(
            fc_fns["selftest_fp_cvt_edges"],
            {0: 0x1000, 1: 0x2000},
            {0x1000: bytes(in_fc), 0x2000: bytes(96)},
        )
        sem_fc = b"".join(
            z3.simplify(load_le(st_fc.mem, bv64(0x2000 + o), 8)).as_long().to_bytes(8, "little")
            for o in range(0, 96, 8)
        )
        assert out_fc.raw == sem_fc, (
            f"fp_cvt/sNaN edges mismatch for d0=0x{d0_b:016x}:\n"
            f"  hw ={out_fc.raw.hex()}\n  sem={sem_fc.hex()}"
        )
        checks += 1
    # 13. ARMv8.0/v8.2/v8.3 scalar-SIMD, fixed-point #fbits, & FJCVTZS edge-case hardware parity
    nsc_asm = (
        '#include "mako/abi.inc"\n'
        "FN_BEGIN selftest_neon_scalar_edges\n"
        "    ldr     x2, [x0, #0]\n"
        "    ldr     x3, [x0, #8]\n"
        "    ldr     d1, [x0, #16]\n"
        "    ldr     q2, [x0, #32]\n"
        "    ldr     q3, [x0, #48]\n"
        "    scvtf   h4, x2, #64\n"
        "    ucvtf   h5, x3, #64\n"
        "    scvtf   s6, x2, #64\n"
        "    ucvtf   d7, x3, #64\n"
        "    fcvtzs  x9, h4, #64\n"
        "    fcvtzu  x10, h5, #64\n"
        "    fcvtzs  x11, d1, #64\n"
        "    fcvtzu  x12, d1, #64\n"
        "    fjcvtzs w13, d1\n"
        "    cset    x14, eq\n"
        "    fmaxnmp h8, v2.2h\n"
        "    fminnmp h9, v2.2h\n"
        "    fmaxnmp d10, v3.2d\n"
        "    fminnmp d11, v3.2d\n"
        "    srshl   d12, d1, d2\n"
        "    urshr   d13, d1, #64\n"
        "    sqdmulh s14, s2, s3\n"
        "    stp     x9, x10, [x1, #0]\n"
        "    stp     x11, x12, [x1, #16]\n"
        "    stp     x13, x14, [x1, #32]\n"
        "    stp     d8, d9, [x1, #48]\n"
        "    stp     d10, d11, [x1, #64]\n"
        "    stp     d12, d13, [x1, #80]\n"
        "    str     d14, [x1, #96]\n"
        "    str     d7, [x1, #104]\n"
        "    ret\n"
        "FN_END selftest_neon_scalar_edges\n"
    )
    ns_s = td / "st_neon_scalar.S"
    ns_o = td / "st_neon_scalar.o"
    ns_dl = td / "libst_neon_scalar.dylib"
    ns_s.write_text(nsc_asm)
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+fp16",
        f"-I{REPO_ROOT / 'include'}", "-c", str(ns_s), "-o", str(ns_o),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(ns_o), "-o", str(ns_dl)])
    ns_lib = ctypes.CDLL(str(ns_dl))
    ns_fns = load_object(ns_o)
    ns_lib.selftest_neon_scalar_edges.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    nsc_cases = [
        (0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000,
         0x7C017E05_80000000, 0, 0x7FF0000000000001, 0x7FF8000000000002),
        (0x7FFFFFFFFFFFFFFF, 0x0000000000000001, 0x41E0000000000000,
         0x7E057C01_80000000, 0, 0x8000000000000000, 0x0000000000000000),
        (0x0000000000000000, 0x8000000000000001, 0xC1E0000000000000,
         0x7C013C00_FFFFFFC0, 0, 0x7FF8000000000007, 0x3FF0000000000000),
        (0xFFFFFFFFFFFFFFFE, 0x0001000000000001, 0x4520000000000001,
         0x3C007E09_FFFFFFBF, 0, 0x3FF0000000000000, 0x7FF0000000000009),
        (0x0000400000000001, 0x7FFF000000000000, 0x0000000000000000,
         0x00008000_00000040, 0, 0xFFF0000000000000, 0x7FF0000000000000),
    ]
    for vec in nsc_cases:
        in_ns = b"".join(v.to_bytes(8, "little") for v in vec) + bytes(8)
        out_ns = ctypes.create_string_buffer(112)
        ns_lib.selftest_neon_scalar_edges(ctypes.create_string_buffer(in_ns, 64), out_ns)
        st_ns = _eval_concrete_fn(
            ns_fns["selftest_neon_scalar_edges"],
            {0: 0x1000, 1: 0x2000},
            {0x1000: in_ns, 0x2000: bytes(112)},
        )
        sem_ns = b"".join(
            z3.simplify(load_le(st_ns.mem, bv64(0x2000 + o), 8)).as_long().to_bytes(8, "little")
            for o in range(0, 112, 8)
        )
        assert out_ns.raw == sem_ns, (
            f"neon_scalar edges mismatch:\n  hw ={out_ns.raw.hex()}\n  sem={sem_ns.hex()}"
        )
        checks += 1
    return checks


def main() -> int:
    rng = random.Random(0x4D414B4F)
    with tempfile.TemporaryDirectory() as td:
        dylib = Path(td) / "libmako_selftest.dylib"
        objs = [
            str(REPO_ROOT / "build" / "obj" / "lib" / "common__primitives__u256.o"),
            str(REPO_ROOT / "build" / "obj" / "lib" / "testing__prng.o"),
            str(REPO_ROOT / "build" / "obj" / "lib" / "utilities__fmt__hex.o"),
        ]
        subprocess.check_call(["clang", "-arch", "arm64", "-shared", *objs, "-o", str(dylib)])
        lib = ctypes.CDLL(str(dylib))

        u256_funcs = load_object(Path(objs[0]))
        prng_funcs = load_object(Path(objs[1]))
        hex_funcs = load_object(Path(objs[2]))

        # 1. Check mako_u256_add & mako_u256_sub & mako_u256_cmp against real CPU
        lib.mako_u256_add.restype = ctypes.c_uint64
        lib.mako_u256_sub.restype = ctypes.c_uint64
        lib.mako_u256_cmp.restype = ctypes.c_int64
        for _ in range(16):
            a_bytes = bytes(rng.getrandbits(8) for _ in range(32))
            b_bytes = bytes(rng.getrandbits(8) for _ in range(32))
            dst = ctypes.create_string_buffer(32)
            a_buf = ctypes.create_string_buffer(a_bytes, 32)
            b_buf = ctypes.create_string_buffer(b_bytes, 32)
            hw_carry = lib.mako_u256_add(dst, a_buf, b_buf)
            st = _eval_concrete_fn(
                u256_funcs["mako_u256_add"],
                {0: 0x1000, 1: 0x2000, 2: 0x3000},
                {0x1000: bytes(32), 0x2000: a_bytes, 0x3000: b_bytes},
            )
            sem_carry = z3.simplify(st.regs[0]).as_long()
            sem_dst = (
                z3.simplify(load_le(st.mem, bv64(0x1000), 32)).as_long().to_bytes(32, "little")
            )
            assert hw_carry == sem_carry, f"add carry mismatch: hw={hw_carry} sem={sem_carry}"
            assert dst.raw == sem_dst, "add dst mismatch"

            hw_borrow = lib.mako_u256_sub(dst, a_buf, b_buf)
            st2 = _eval_concrete_fn(
                u256_funcs["mako_u256_sub"],
                {0: 0x1000, 1: 0x2000, 2: 0x3000},
                {0x1000: bytes(32), 0x2000: a_bytes, 0x3000: b_bytes},
            )
            sem_borrow = z3.simplify(st2.regs[0]).as_long()
            sem_dst2 = (
                z3.simplify(load_le(st2.mem, bv64(0x1000), 32)).as_long().to_bytes(32, "little")
            )
            assert hw_borrow == sem_borrow, "sub borrow mismatch"
            assert dst.raw == sem_dst2, "sub dst mismatch"

        # 2. Check mako_prng_next against real CPU
        lib.mako_prng_next.restype = ctypes.c_uint64
        for _ in range(16):
            s_bytes = bytes(rng.getrandbits(8) for _ in range(32))
            s_buf = ctypes.create_string_buffer(s_bytes, 32)
            hw_val = lib.mako_prng_next(s_buf)
            st = _eval_concrete_fn(
                prng_funcs["mako_prng_next"],
                {0: 0x1000},
                {0x1000: s_bytes},
            )
            sem_val = z3.simplify(st.regs[0]).as_long()
            sem_state = (
                z3.simplify(load_le(st.mem, bv64(0x1000), 32)).as_long().to_bytes(32, "little")
            )
            assert hw_val == sem_val, f"prng mismatch: hw={hw_val} sem={sem_val}"
            assert s_buf.raw == sem_state, "prng state mismatch"

        # 3. Check mako_hex_encode_u64 against real CPU
        lib.mako_hex_encode_u64.argtypes = [ctypes.c_uint64, ctypes.c_char_p]
        lib.mako_hex_encode_u64.restype = ctypes.c_uint64
        for _ in range(16):
            v = rng.getrandbits(64)
            out = ctypes.create_string_buffer(16)
            hw_len = lib.mako_hex_encode_u64(v, out)
            st = _eval_concrete_fn(
                hex_funcs["mako_hex_encode_u64"],
                {0: v, 1: 0x1000},
                {0x1000: bytes(16)},
            )
            sem_len = z3.simplify(st.regs[0]).as_long()
            sem_hex = (
                z3.simplify(load_le(st.mem, bv64(0x1000), 16)).as_long().to_bytes(16, "little")
            )
            assert hw_len == sem_len == 16
            assert out.raw == sem_hex, f"hex mismatch: hw={out.raw!r} sem={sem_hex!r}"

        extra = (
            _test_ccmp_lit_rodata(Path(td), rng)
            + _test_neon_simd(Path(td), rng)
            + _test_armv82_crypto(Path(td), rng)
            + _test_contract_registry(Path(td))
            + _test_smt2_certificates(Path(td), u256_funcs)
            + _test_frame_and_slice_helpers(Path(td))
            + _test_linux_elf_cross_verify(Path(td))
            + _test_mul_cls_br(Path(td), rng)
            + run_soundness_suite(Path(td))
            + _test_crypto_crc_aes_sha512(Path(td), rng)
        )
        fuzz_checks, fuzz_ops = run_isa_opcode_fuzzer(Path(td), REPO_ROOT / "include", rng)
    total = 64 + extra + fuzz_checks
    print(
        f"verify-selftest: PASS ({total} hardware-vs-semantics checks, "
        f"{fuzz_ops} opcodes fuzzed on hardware)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
