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
from spec_api import ProofSpec, mount_rodata, verify_function  # noqa: E402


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

        extra = _test_ccmp_lit_rodata(Path(td), rng)
    total = 64 + extra
    print(f"verify-selftest: PASS ({total} randomized hardware-vs-semantics differential checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
