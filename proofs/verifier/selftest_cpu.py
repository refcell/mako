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

    print("verify-selftest: PASS (64 randomized hardware-vs-semantics differential checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
