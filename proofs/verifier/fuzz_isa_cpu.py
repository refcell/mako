"""Instruction-level random Apple Silicon differential fuzzer covering every decoded opcode."""

from __future__ import annotations

import ctypes
import random
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Set, Tuple
import z3

from aarch64_decode import decode_aarch64
from aarch64_sem import BV64, MemRegion, SymMem, SymState, bv128, bv64, load_le, step_insn
from obj_loader import FuncImage, load_object
from spec_api import mount_rodata

# Every executable AArch64 opcode modeled in aarch64_sem.step_insn (excl. BRK/SVC/BLR).
REQUIRED_FUZZ_OPS: Set[str] = {
    "ADC", "ADD_EXT", "ADD_IMM", "ADD_REG", "ADR", "ADRP", "AESD", "AESE", "AESIMC", "AESMC",
    "AND_IMM", "AND_REG", "ASRV", "AUTIASP", "B", "BCAX", "BFM", "BIC_REG", "BL", "BR", "BTI",
    "B_COND", "CAS", "CBNZ", "CBZ", "CCMN_IMM", "CCMN_REG", "CCMP_IMM", "CCMP_REG", "CLREX",
    "CLS", "CLZ", "CRC32B", "CRC32CB", "CRC32CH", "CRC32CW", "CRC32CX", "CRC32H", "CRC32W",
    "EOR_REG", "EXTR", "FABS", "FADD", "FCMP", "FCMP_Z", "FCSEL", "FCVT", "FCVTZS", "FCVTZU",
    "FDIV", "FMADD", "FMOV_G2V", "FMOV_V", "FMOV_V2G", "FMSUB", "FMUL", "FNEG", "FNMADD",
    "FNMSUB", "FSQRT", "FSUB", "HINT", "ISB", "LDADD", "LDAR", "LDAXR", "LDCLR",
    "LDEOR", "LDP", "LDR", "LDR_LIT", "LDSET", "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN", "LDXR",
    "LSLV", "LSRV", "MADD",
    "MOVK", "MOVN", "MOVZ", "MSUB", "NOP", "ORN_REG", "ORR_IMM", "ORR_REG", "PACIASP",
    "PMULL", "PMULL2", "PRFM_LIT", "RAX1", "RBIT", "RET", "REV", "REV16", "REV32", "RORV",
    "SBC", "SBFM", "SCVTF", "SDIV", "SDOT", "SHA256H", "SHA256H2", "SHA256SU0", "SHA256SU1",
    "SHA512H", "SHA512H2", "SHA512SU0", "SHA512SU1",
    "SMADDL", "SMSUBL", "SMULH", "STLR", "STLXR", "STP", "STR", "STXR", "SUB_EXT", "SUB_IMM",
    "SUB_REG", "SWP", "TBNZ", "TBZ",
    "UBFM", "UCVTF", "UDIV", "UDOT", "UMADDL", "UMSUBL", "UMULH", "VABS", "VADD", "VADDV", "VAND",
    "VBIC", "VBIF", "VBIT", "VBSL", "VCLZ", "VCMEQ", "VCMEQ_Z", "VCMGT", "VCMHI", "VCMHS",
    "VCMTST", "VCNT", "VDUP_E", "VDUP_G", "VEOR", "VEXT", "VINS_E", "VINS_G", "VLD1", "VLDP",
    "VLDR", "VLDR_LIT", "VMOVI", "VMUL", "VNEG", "VNOT", "VORN", "VORR", "VRBIT", "VREV16",
    "VREV32", "VREV64", "VSHL_IMM", "VSMAX", "VSMIN", "VSMOV", "VSSHL", "VSSHR_IMM", "VST1",
    "VSTP", "VSTR", "VSUB", "VTBL", "VTBX", "VTRN1", "VTRN2", "VUMAX", "VUMAXV", "VUMIN",
    "VUMINV", "VUMOV", "VUSHL", "VUSHR_IMM", "VUZP1", "VUZP2", "VZIP1", "VZIP2", "XAR", "XPACLRI",
    "AXFLAG", "CASP", "CFINV", "FMAX", "FMAXNM", "FMIN", "FMINNM", "FRINTA", "FRINTM", "FRINTN",
    "FRINTP", "FRINTZ", "LDAXP", "LDXP", "RMIF", "SETF16", "SETF8", "STLXP", "STXP", "VFABS",
    "VFADD", "VFCMEQ", "VFCMGE", "VFCMGT", "VFCVTZS", "VFCVTZU", "VFDIV", "VFMAX", "VFMIN",
    "VFMLA", "VFMLS", "VFMUL", "VFNEG", "VFSQRT", "VFSUB", "VSCVTF", "VUCVTF", "XAFLAG",
    "FABS_H", "FADD_H", "FCMP_H", "FCMP_HZ", "FCSEL_H", "FCVT_H", "FCVTZS_H", "FCVTZU_H",
    "FDIV_H", "FMADD_H", "FMAX_H", "FMAXNM_H", "FMIN_H", "FMINNM_H", "FMOV_H", "FMSUB_H",
    "FMUL_H", "FNEG_H", "FNMADD_H", "FNMSUB_H", "FRINTA_H", "FRINTM_H", "FRINTN_H", "FRINTP_H",
    "FRINTZ_H", "FSQRT_H", "FSUB_H", "SCVTF_H", "UCVTF_H",
    "VFABS_H", "VFADD_H", "VFCMEQ_H", "VFCMGE_H", "VFCMGT_H", "VFCVTZS_H", "VFCVTZU_H",
    "VFDIV_H", "VFMAX_H", "VFMIN_H", "VFMLA_H", "VFMLS_H", "VFMUL_H", "VFNEG_H", "VFSQRT_H",
    "VFSUB_H", "VSCVTF_H", "VUCVTF_H",
    "VSHRN", "VSLI", "VSRI", "VSSHLL", "VSSRA", "VUSHLL", "VUSRA",
    "FCVTAS", "FCVTAU", "FCVTMS", "FCVTMU", "FCVTNS", "FCVTNU", "FCVTPS", "FCVTPU",
    "FCVTAS_H", "FCVTAU_H", "FCVTMS_H", "FCVTMU_H",
    "FCVTNS_H", "FCVTNU_H", "FCVTPS_H", "FCVTPU_H",
    "VFCVTAS", "VFCVTAU", "VFCVTMS", "VFCVTMU", "VFCVTNS", "VFCVTNU", "VFCVTPS", "VFCVTPU",
    "VFCVTAS_H", "VFCVTAU_H", "VFCVTMS_H", "VFCVTMU_H",
    "VFCVTNS_H", "VFCVTNU_H", "VFCVTPS_H", "VFCVTPU_H",
    "FRINTI", "FRINTX", "FRINTI_H", "FRINTX_H",
    "VFRINTI", "VFRINTX", "VFRINTI_H", "VFRINTX_H",
    "FRINT32Z", "FRINT32X", "FRINT64Z", "FRINT64X",
    "VFRINT32Z", "VFRINT32X", "VFRINT64Z", "VFRINT64X",
}

_STATE_SIZE = 256
_SCRATCH_OFF = 72
_VREG_OFF = 128

_CONDS = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"]
_SHIFTS = ["lsl", "lsr", "asr"]
_LOG_SHIFTS = ["lsl", "lsr", "asr", "ror"]
_EXTENDS = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]
_BITMASKS_64 = [0xFF, 0xFFFF, 0x0F0F0F0F0F0F0F0F, 0x5555555555555555, 0xFFFF0000FFFF0000]
_BITMASKS_32 = [0xFF, 0xFFFF, 0x0F0F0F0F, 0x55555555, 0xF0F0F0F0]


def _wrap_harness(name: str, body_lines: List[str], extra_tail: List[str] | None = None) -> str:
    """Wrap body in a 256B state harness (x0..x7, flags@64, scratch@72..127, q0..q7@128..255)."""
    lines = [
        f"FN_BEGIN {name}",
        "    stp     x29, x30, [sp, #-32]!",
        "    stp     x19, x20, [sp, #16]",
        "    mov     x19, x0",
        "    add     x8, x19, #72",
        "    ldp     q0, q1, [x19, #128]",
        "    ldp     q2, q3, [x19, #160]",
        "    ldp     q4, q5, [x19, #192]",
        "    ldp     q6, q7, [x19, #224]",
        "    ldp     x0, x1, [x19, #0]",
        "    ldp     x2, x3, [x19, #16]",
        "    ldp     x4, x5, [x19, #32]",
        "    ldp     x6, x7, [x19, #48]",
        "    cmp     x0, x1",
    ]
    lines.extend("    " + ln if not ln.startswith((".", "#")) else ln for ln in body_lines)
    lines.extend([
        "    cset    x9, mi",
        "    cset    x10, eq",
        "    cset    x11, hs",
        "    cset    x12, vs",
        "    orr     x13, x12, x11, lsl #1",
        "    orr     x13, x13, x10, lsl #2",
        "    orr     x13, x13, x9, lsl #3",
        "    str     x13, [x19, #64]",
        "    stp     x0, x1, [x19, #0]",
        "    stp     x2, x3, [x19, #16]",
        "    stp     x4, x5, [x19, #32]",
        "    stp     x6, x7, [x19, #48]",
        "    stp     q0, q1, [x19, #128]",
        "    stp     q2, q3, [x19, #160]",
        "    stp     q4, q5, [x19, #192]",
        "    stp     q6, q7, [x19, #224]",
        "    ldp     x19, x20, [sp, #16]",
        "    ldp     x29, x30, [sp], #32",
        "    ret",
    ])
    if extra_tail:
        lines.extend(extra_tail)
    lines.append(f"FN_END {name}")
    return "\n".join(lines)


def _gen_int_alu_body(rng: random.Random, idx: int) -> List[str]:
    r = lambda: rng.randint(0, 7)
    c1, c2, c3, c4 = (rng.choice(_CONDS) for _ in range(4))
    bm64 = rng.choice(_BITMASKS_64)
    bm32 = rng.choice(_BITMASKS_32)
    sh = rng.choice(_SHIFTS)
    lsh = rng.choice(_LOG_SHIFTS)
    ext1 = rng.choice(_EXTENDS)
    ext2 = rng.choice(_EXTENDS)
    amt = rng.randint(1, 31)
    bf_r = rng.randint(1, 20)
    bf_w = rng.randint(1, 15)
    return [
        "nop",
        f"add     x{r()}, x{r()}, #{rng.randint(0, 4095)}",
        f"adds    w{r()}, w{r()}, #{rng.randint(0, 4095)}",
        f"sub     x{r()}, x{r()}, #{rng.randint(0, 4095)}",
        f"subs    x{r()}, x{r()}, #{rng.randint(0, 4095)}",
        f"add     x{r()}, x{r()}, x{r()}, {sh} #{amt}",
        f"subs    w{r()}, w{r()}, w{r()}, {sh} #{rng.randint(0, 31)}",
        f"add     x{r()}, x{r()}, w{r()}, {ext1} #{rng.randint(0, 4)}" if not ext1.endswith("x")
        else f"add     x{r()}, x{r()}, x{r()}, {ext1} #{rng.randint(0, 4)}",
        f"subs    x{r()}, x{r()}, w{r()}, {ext2} #{rng.randint(0, 4)}" if not ext2.endswith("x")
        else f"subs    x{r()}, x{r()}, x{r()}, {ext2} #{rng.randint(0, 4)}",
        f"adcs    x{r()}, x{r()}, x{r()}",
        f"sbcs    w{r()}, w{r()}, w{r()}",
        f"ccmp    x{r()}, x{r()}, #{rng.randint(0, 15)}, {c1}",
        f"ccmp    w{r()}, #{rng.randint(0, 31)}, #{rng.randint(0, 15)}, {c2}",
        f"ccmn    x{r()}, x{r()}, #{rng.randint(0, 15)}, {c3}",
        f"ccmn    w{r()}, #{rng.randint(0, 31)}, #{rng.randint(0, 15)}, {c4}",
        f"movz    x{r()}, #0x{rng.getrandbits(16):x}, lsl #{rng.choice([0, 16, 32, 48])}",
        f"movn    w{r()}, #0x{rng.getrandbits(16):x}, lsl #{rng.choice([0, 16])}",
        f"movk    x{r()}, #0x{rng.getrandbits(16):x}, lsl #{rng.choice([0, 16, 32, 48])}",
        f"and     x{r()}, x{r()}, #0x{bm64:x}",
        f"orr     w{r()}, w{r()}, #0x{bm32:x}",
        f"eor     x{r()}, x{r()}, #0x{bm64:x}",
        f"ands    x{r()}, x{r()}, x{r()}, {lsh} #{amt}",
        f"bics    w{r()}, w{r()}, w{r()}, {lsh} #{rng.randint(0, 31)}",
        f"orr     x{r()}, x{r()}, x{r()}, {lsh} #{amt}",
        f"orn     x{r()}, x{r()}, x{r()}, {lsh} #{amt}",
        f"eor     x{r()}, x{r()}, x{r()}, {lsh} #{amt}",
        f"eon     w{r()}, w{r()}, w{r()}, {lsh} #{rng.randint(0, 31)}",
        f"ubfx    x{r()}, x{r()}, #{bf_r}, #{bf_w}",
        f"sbfx    x{r()}, x{r()}, #{bf_r}, #{bf_w}",
        f"bfi     x{r()}, x{r()}, #{bf_r}, #{bf_w}",
        f"extr    x{r()}, x{r()}, x{r()}, #{rng.randint(0, 63)}",
        f"lslv    x{r()}, x{r()}, x{r()}",
        f"lsrv    x{r()}, x{r()}, x{r()}",
        f"asrv    w{r()}, w{r()}, w{r()}",
        f"rorv    x{r()}, x{r()}, x{r()}",
        f"csel    x{r()}, x{r()}, x{r()}, {c1}",
        f"csinc   x{r()}, x{r()}, x{r()}, {c2}",
        f"csinv   w{r()}, w{r()}, w{r()}, {c3}",
        f"csneg   x{r()}, x{r()}, x{r()}, {c4}",
        f"rbit    x{r()}, x{r()}",
        f"rev16   x{r()}, x{r()}",
        f"rev32   x{r()}, x{r()}",
        f"rev     w{r()}, w{r()}",
        f"clz     x{r()}, x{r()}",
        f"cls     x{r()}, x{r()}",
        f"cls     w{r()}, w{r()}",
        f"smaddl  x{r()}, w{r()}, w{r()}, x{r()}",
        f"smsubl  x{r()}, w{r()}, w{r()}, x{r()}",
        f"umaddl  x{r()}, w{r()}, w{r()}, x{r()}",
        f"umsubl  x{r()}, w{r()}, w{r()}, x{r()}",
        f"madd    x{r()}, x{r()}, x{r()}, x{r()}",
        f"msub    w{r()}, w{r()}, w{r()}, w{r()}",
        f"umulh   x{r()}, x{r()}, x{r()}",
        f"smulh   x{r()}, x{r()}, x{r()}",
        f"udiv    x{r()}, x{r()}, x{r()}",
        f"sdiv    x{r()}, x{r()}, x{r()}",
        f"sdiv    w{r()}, w{r()}, w{r()}",
    ]


def _gen_branch_mem_body(rng: random.Random, idx: int) -> Tuple[List[str], List[str]]:
    c1 = rng.choice(_CONDS)
    bit_t = rng.randint(0, 63)
    lit64 = rng.getrandbits(64)
    lit32 = rng.getrandbits(32)
    qlo, qhi = rng.getrandbits(64), rng.getrandbits(64)
    body = [
        f"prfm    pldl1keep, .Lflit64_{idx}",
        f"ldr     x9, .Lflit64_{idx}",
        f"ldrsw   x10, .Lflit32_{idx}",
        f"adr     x11, .Lflit64_{idx}",
        "ldr     x12, [x11]",
        "eor     x0, x0, x9",
        "add     x1, x1, x10",
        "eor     x2, x2, x12",
        "ADR_PAGE(x11, .Lfuzz_ro)",
        "ADD_PAGEOFF(x11, .Lfuzz_ro)",
        "ldr     x12, [x11, #8]",
        "eor     x3, x3, x12",
        # Memory modes inside [x8, x8 + 56): uoff, unscaled, pre, post, reg, signed, ldp/stp
        "stp     x0, x1, [x8, #0]",
        "ldp     x4, x5, [x8, #0]",
        "str     x2, [x8, #16]",
        "ldr     x6, [x8, #16]",
        "stur    w3, [x8, #24]",
        "ldursw  x7, [x8, #24]",
        "mov     x11, x8",
        "strb    w0, [x11, #32]!",
        "ldrsb   x12, [x11], #-32",
        "eor     x4, x4, x12",
        "mov     x13, #3",
        "ldr     w14, [x8, x13, lsl #2]",
        "eor     x5, x5, x14",
        # Branches: B_COND, CBZ, CBNZ, TBZ, TBNZ, B, BL
        f"cmp     x0, x1",
        f"b.{c1}  .Lfbc_{idx}",
        "add     x0, x0, #13",
        f"b       .Lfbc_end_{idx}",
        f".Lfbc_{idx}:",
        "sub     x0, x0, #7",
        f".Lfbc_end_{idx}:",
        f"cbz     x2, .Lfcbz_{idx}",
        "eor     x2, x2, x3",
        f".Lfcbz_{idx}:",
        f"cbnz    w3, .Lfcbnz_{idx}",
        "add     x3, x3, #19",
        f".Lfcbnz_{idx}:",
        f"tbz     x4, #{bit_t}, .Lftbz_{idx}",
        "add     x4, x4, #3",
        f".Lftbz_{idx}:",
        f"tbnz    x5, #{rng.randint(0, 63)}, .Lftbnz_{idx}",
        "sub     x5, x5, #5",
        f".Lftbnz_{idx}:",
        "bl      SYM(fuzz_helper_mix)",
        # Bounded 4-entry BR jump table in text section
        "and     x11, x0, #3",
        f"adr     x12, .Lfjt_{idx}",
        "add     x12, x12, x11, lsl #2",
        "br      x12",
        f".Lfjt_{idx}:",
        f"b       .Lfjt0_{idx}",
        f"b       .Lfjt1_{idx}",
        f"b       .Lfjt2_{idx}",
        f"b       .Lfjt3_{idx}",
        f".Lfjt0_{idx}:",
        "add     x0, x0, #11",
        f"b       .Lfjt_end_{idx}",
        f".Lfjt1_{idx}:",
        "add     x0, x0, #22",
        f"b       .Lfjt_end_{idx}",
        f".Lfjt2_{idx}:",
        "add     x0, x0, #33",
        f"b       .Lfjt_end_{idx}",
        f".Lfjt3_{idx}:",
        "add     x0, x0, #44",
        f".Lfjt_end_{idx}:",
        f"ldr     q7, .Lfqlit_{idx}",
        "eor     v0.16b, v0.16b, v7.16b",
    ]
    tail = [
        ".p2align 4",
        f".Lfqlit_{idx}:",
        f"    .quad 0x{qlo:016x}, 0x{qhi:016x}",
        f".Lflit64_{idx}:",
        f"    .quad 0x{lit64:016x}",
        f".Lflit32_{idx}:",
        f"    .word 0x{lit32:08x}",
    ]
    return body, tail


def _gen_neon_crypto_body(rng: random.Random) -> List[str]:
    v = lambda: rng.randint(0, 7)
    r = lambda: rng.randint(0, 7)
    ext_imm = rng.randint(0, 15)
    xar_imm = rng.randint(0, 63)
    movi_b = rng.getrandbits(8)
    return [
        # SIMD load/store pair & single into scratch [x8..x8+55]
        "stp     q0, q1, [x8, #0]",
        "ldp     q2, q3, [x8, #0]",
        "str     q4, [x8, #32]",
        "ldr     q5, [x8, #32]",
        "str     d6, [x8, #48]",
        "ldr     d7, [x8, #48]",
        # Bitwise NEON
        f"and     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"bic     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"orr     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"orn     v{v()}.8b, v{v()}.8b, v{v()}.8b",
        f"eor     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"bsl     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"bit     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"bif     v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"not     v{v()}.16b, v{v()}.16b",
        f"rev64   v{v()}.16b, v{v()}.16b",
        f"rev32   v{v()}.16b, v{v()}.16b",
        f"rev16   v{v()}.16b, v{v()}.16b",
        f"ext     v{v()}.16b, v{v()}.16b, v{v()}.16b, #{ext_imm}",
        f"tbl     v{v()}.16b, {{v0.16b, v1.16b}}, v{v()}.16b",
        f"tbx     v{v()}.16b, {{v2.16b, v3.16b, v4.16b}}, v{v()}.16b",
        f"add     v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"sub     v{v()}.2d, v{v()}.2d, v{v()}.2d",
        # GPR <-> SIMD
        f"fmov    d{v()}, x{r()}",
        f"fmov    x{r()}, d{v()}",
        f"fmov    v{v()}.d[1], x{r()}",
        f"fmov    x{r()}, v{v()}.d[1]",
        f"ins     v{v()}.s[{rng.randint(0, 3)}], w{r()}",
        f"umov    w{r()}, v{v()}.h[{rng.randint(0, 7)}]",
        f"dup     v{v()}.2d, x{r()}",
        f"movi    v{v()}.16b, #0x{movi_b:x}",
        # ARMv8.2 SHA3 + SHA256
        f"eor3    v{v()}.16b, v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"bcax    v{v()}.16b, v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"rax1    v{v()}.2d, v{v()}.2d, v{v()}.2d",
        f"xar     v{v()}.2d, v{v()}.2d, v{v()}.2d, #{xar_imm}",
        "sha256h   q0, q1, v2.4s",
        "sha256h2  q1, q3, v2.4s",
        "sha256su0 v4.4s, v5.4s",
        "sha256su1 v4.4s, v6.4s, v7.4s",
        # ARMv8.1/v8.2 CRC32/CRC32C, AES, PMULL/PMULL2, SHA-512
        f"crc32b  w{r()}, w{r()}, w{r()}",
        f"crc32h  w{r()}, w{r()}, w{r()}",
        f"crc32w  w{r()}, w{r()}, w{r()}",
        f"crc32x  w{r()}, w{r()}, x{r()}",
        f"crc32cb w{r()}, w{r()}, w{r()}",
        f"crc32ch w{r()}, w{r()}, w{r()}",
        f"crc32cw w{r()}, w{r()}, w{r()}",
        f"crc32cx w{r()}, w{r()}, x{r()}",
        f"aese    v{v()}.16b, v{v()}.16b",
        f"aesmc   v{v()}.16b, v{v()}.16b",
        f"aesimc  v{v()}.16b, v{v()}.16b",
        f"aesd    v{v()}.16b, v{v()}.16b",
        f"pmull   v{v()}.1q, v{v()}.1d, v{v()}.1d",
        f"pmull2  v{v()}.1q, v{v()}.2d, v{v()}.2d",
        f"pmull   v{v()}.8h, v{v()}.8b, v{v()}.8b",
        f"pmull2  v{v()}.8h, v{v()}.16b, v{v()}.16b",
        "sha512h   q0, q1, v2.2d",
        "sha512h2  q3, q4, v5.2d",
        "sha512su0 v6.2d, v7.2d",
        "sha512su1 v4.2d, v5.2d, v6.2d",
        # Extended NEON ALU, compares, permutes, SMOV/INS/DUP, reductions, LD1/ST1
        f"shl     v{v()}.16b, v{v()}.16b, #{rng.randint(1, 7)}",
        f"ushr    v{v()}.4s, v{v()}.4s, #{rng.randint(1, 31)}",
        f"sshr    v{v()}.2d, v{v()}.2d, #{rng.randint(1, 63)}",
        f"cmeq    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"cmeq    v{v()}.4s, v{v()}.4s, #0",
        f"cmgt    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"cmhi    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"cmhs    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"cmtst   v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"mul     v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"uzp1    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"uzp2    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"zip1    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"zip2    v{v()}.2d, v{v()}.2d, v{v()}.2d",
        f"trn1    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"trn2    v{v()}.2d, v{v()}.2d, v{v()}.2d",
        f"smov    x{r()}, v{v()}.h[{rng.randint(0, 7)}]",
        f"ins     v{v()}.s[{rng.randint(0, 3)}], v{v()}.s[{rng.randint(0, 3)}]",
        f"dup     v{v()}.4s, v{v()}.s[{rng.randint(0, 3)}]",
        f"umaxv   b{v()}, v{v()}.16b",
        f"uminv   b{v()}, v{v()}.16b",
        f"addv    s{v()}, v{v()}.4s",
        "mov     x11, x8",
        "st1     {v0.16b, v1.16b}, [x11], #32",
        "ld1     {v2.16b, v3.16b}, [x8]",
        # ARMv8 barriers, LDAR/STLR, and ARMv8.1 LSE atomics on scratch [x8..x8+55]
        "dmb     ish",
        "dsb     sy",
        "isb",
        "stlr    x0, [x8, #0]",
        "ldar    x1, [x8, #0]",
        "casal   x1, x2, [x8]",
        "swpal   x3, x4, [x8]",
        "ldaddal x2, x5, [x8]",
        "ldclral x3, x6, [x8]",
        "ldeoral x4, x7, [x8]",
        "ldsetal x5, x0, [x8]",
        "ldsmax  x1, x2, [x8]",
        "ldsmin  x3, x4, [x8]",
        "ldumax  x5, x6, [x8]",
        "ldumin  x7, x0, [x8]",
        # ARMv8.0 LL/SC (LDXR/STXR/LDAXR/STLXR/CLREX) + BTI + PAC hints
        "bti     jc",
        "yield",
        "paciasp",
        "autiasp",
        "xpaclri",
        "ldxr    x9, [x8]",
        "add     x9, x9, #1",
        "stxr    w10, x9, [x8]",
        "ldaxr   x11, [x8]",
        "add     x11, x11, #2",
        "stlxr   w12, x11, [x8]",
        "clrex",
        # Vector popcount/math/dot-product (CNT/VCLZ/VRBIT/VABS/VNEG/S-UMAX/USHL/SSHL/SDOT/UDOT)
        f"cnt     v{v()}.16b, v{v()}.16b",
        f"clz     v{v()}.4s, v{v()}.4s",
        f"rbit    v{v()}.16b, v{v()}.16b",
        f"abs     v{v()}.4s, v{v()}.4s",
        f"neg     v{v()}.2d, v{v()}.2d",
        f"smax    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"smin    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"umax    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"umin    v{v()}.16b, v{v()}.16b, v{v()}.16b",
        f"ushl    v{v()}.4s, v{v()}.4s, v{v()}.4s",
        f"sshl    v{v()}.2d, v{v()}.2d, v{v()}.2d",
        f"sdot    v{v()}.4s, v{v()}.16b, v{v()}.16b",
        f"udot    v{v()}.4s, v{v()}.16b, v{v()}.16b",
        # ARMv8 IEEE-754 scalar FP (derived via SCVTF/UCVTF from finite GPRs -> non-NaN)
        "scvtf   d0, x0",
        "ucvtf   d1, x1",
        "scvtf   s2, w2",
        "ucvtf   s3, w3",
        "fcvt    d2, s2",
        "fadd    d4, d0, d1",
        "fsub    d5, d4, d2",
        "fmul    d6, d0, d2",
        "fabs    d7, d1",
        "fmov    d3, d7",
        "fneg    d3, d3",
        "fsqrt   d7, d7",
        "fadd    d7, d7, d4",
        "orr     x9, x2, #1",
        "ucvtf   d2, x9",
        "fdiv    d4, d5, d2",
        "fmadd   d5, d4, d0, d1",
        "fmsub   d5, d4, d2, d5",
        "fnmadd  d6, d0, d2, d6",
        "fnmsub  d6, d1, d2, d6",
        "fcmp    d5, d6",
        "fcsel   d4, d5, d6, lt",
        "fcmp    d4, #0.0",
        "fcvtzs  x4, d4",
        "fcvtzu  x5, d7",
        "fcvt    s0, d4",
        "fmax    d2, d4, d5",
        "fmin    d3, d4, d5",
        "fmaxnm  d4, d2, d6",
        "fminnm  d5, d3, d7",
        "frintn  d2, d2",
        "frintp  d3, d3",
        "frintm  d4, d4",
        "frintz  d5, d5",
        "frinta  d6, d6",
        # ARMv8.2 Vector Floating-Point SIMD (.4S / .2D)
        "scvtf   v0.4s, v0.4s",
        "ucvtf   v1.4s, v1.4s",
        "scvtf   v2.2d, v2.2d",
        "ucvtf   v3.2d, v3.2d",
        "fadd    v4.4s, v0.4s, v1.4s",
        "fsub    v5.4s, v4.4s, v0.4s",
        "fmul    v6.2d, v2.2d, v3.2d",
        "fabs    v7.2d, v3.2d",
        "fneg    v8.4s, v5.4s",
        "fsqrt   v7.2d, v7.2d",
        "fmax    v9.4s, v4.4s, v8.4s",
        "fmin    v10.2d, v6.2d, v7.2d",
        "fmla    v4.4s, v0.4s, v1.4s",
        "fmls    v6.2d, v2.2d, v7.2d",
        "fcmeq   v11.4s, v4.4s, v9.4s",
        "fcmgt   v12.2d, v6.2d, v10.2d",
        "fcmge   v13.4s, v9.4s, v5.4s",
        "movi    v14.2d, #0",
        "orr     x10, x3, #1",
        "dup     v14.2d, x10",
        "ucvtf   v14.2d, v14.2d",
        "fdiv    v15.2d, v6.2d, v14.2d",
        "fcvtzs  v0.4s, v4.4s",
        "fcvtzu  v1.2d, v7.2d",
        # ARMv8.4/v8.5 Flag Manipulation & 128-bit Pair Atomics (CASP / LDXP / STXP)
        "cmp     x0, x1",
        "cfinv",
        "adc     x2, x2, x3",
        "setf8   w0",
        "csinc   x3, x3, x4, lt",
        "setf16  w1",
        "csel    x4, x4, x5, eq",
        "rmif    x0, #7, #0xf",
        "csinv   x5, x5, x6, ge",
        "fcmp    d4, d5",
        "axflag",
        "csinc   x6, x6, x7, eq",
        "xaflag",
        "csel    x7, x7, x2, hi",
        "sub     sp, sp, #32",
        "stp     x0, x1, [sp]",
        "mov     x11, sp",
        "mov     x12, x0",
        "mov     x13, x1",
        "mov     x14, x2",
        "mov     x15, x3",
        "casp    x12, x13, x14, x15, [x11]",
        "caspal  x14, x15, x0, x1, [x11]",
        "ldxp    x12, x13, [x11]",
        "stxp    w10, x14, x15, [x11]",
        "ldaxp   x12, x13, [x11]",
        "stlxp   w10, x0, x1, [x11]",
        "ldp     x0, x1, [sp]",
        "add     sp, sp, #32",
        # ARMv8.2 Scalar & Vector IEEE-754 FP16 (.4H/.8H) + NEON Shift-Insert/Narrow/Long
        "and     w9, w0, #0xff",
        "and     w10, w1, #0xff",
        "scvtf   h0, w9",
        "ucvtf   h1, w10",
        "fadd    h2, h0, h1",
        "fsub    h3, h2, h0",
        "fmul    h4, h2, h1",
        "orr     w11, w10, #1",
        "ucvtf   h5, w11",
        "fdiv    h6, h4, h5",
        "fmadd   h2, h0, h1, h6",
        "fmsub   h3, h0, h5, h2",
        "fnmadd  h4, h1, h5, h3",
        "fnmsub  h5, h0, h1, h4",
        "fabs    h6, h4",
        "fmov    h7, h6",
        "fneg    h7, h7",
        "fsqrt   h6, h6",
        "fmax    h2, h2, h6",
        "fmin    h3, h3, h7",
        "fmaxnm  h4, h2, h5",
        "fminnm  h5, h3, h6",
        "frintn  h2, h2",
        "frintp  h3, h3",
        "frintm  h4, h4",
        "frintz  h5, h5",
        "frinta  h6, h6",
        "fcmp    h2, h3",
        "fcsel   h0, h2, h3, lt",
        "fcmp    h0, #0.0",
        "fcvt    s8, h0",
        "fcvt    d9, h6",
        "fcvt    h10, s8",
        "fcvt    h11, d9",
        "fcvtzs  w4, h10",
        "fcvtzu  x5, h11",
        "dup     v0.8h, w9",
        "dup     v1.8h, w11",
        "scvtf   v0.8h, v0.8h",
        "ucvtf   v1.8h, v1.8h",
        "fadd    v2.8h, v0.8h, v1.8h",
        "fsub    v3.4h, v2.4h, v0.4h",
        "fmul    v4.8h, v2.8h, v1.8h",
        "fdiv    v5.8h, v4.8h, v1.8h",
        "fmla    v2.8h, v0.8h, v1.8h",
        "fmls    v4.8h, v0.8h, v5.8h",
        "fabs    v6.8h, v4.8h",
        "fneg    v7.8h, v2.8h",
        "fsqrt   v6.8h, v6.8h",
        "fmax    v8.8h, v2.8h, v6.8h",
        "fmin    v9.8h, v7.8h, v5.8h",
        "fcmeq   v10.8h, v2.8h, v8.8h",
        "fcmgt   v11.8h, v8.8h, v9.8h",
        "fcmge   v12.8h, v6.8h, v5.8h",
        "fcvtzs  v0.8h, v2.8h",
        "fcvtzu  v1.8h, v6.8h",
        "sli     v0.4s, v1.4s, #5",
        "sri     v1.2d, v2.2d, #9",
        "ssra    v2.4s, v3.4s, #5",
        "usra    v3.2d, v4.2d, #7",
        "shrn    v4.8b, v5.8h, #3",
        "shrn2   v4.16b, v6.8h, #4",
        "sshll   v5.8h, v4.8b, #3",
        "ushll2  v6.2d, v0.4s, #9",
        # ARMv8 NEON structure LD2/3/4, ST2/3/4, LD1R/2R/3R/4R & saturating/halving/ABD ops
        "sub     sp, sp, #64",
        "mov     x11, sp",
        "st2     {v0.4s, v1.4s}, [x11], #32",
        "sub     x11, x11, #32",
        "ld2     {v2.4s, v3.4s}, [x11]",
        "st3     {v0.4s, v1.4s, v2.4s}, [x11]",
        "ld3     {v4.4s, v5.4s, v6.4s}, [x11], #48",
        "mov     x11, sp",
        "st4     {v0.4s, v1.4s, v2.4s, v3.4s}, [x11]",
        "ld4     {v7.4s, v8.4s, v9.4s, v10.4s}, [x11], #64",
        "mov     x11, sp",
        "ld1r    {v11.4s}, [x11], #4",
        "ld2r    {v12.4s, v13.4s}, [x11], #8",
        "ld3r    {v14.2s, v15.2s, v16.2s}, [x11], #12",
        "ld4r    {v17.8b, v18.8b, v19.8b, v20.8b}, [x11]",
        "add     sp, sp, #64",
        "sqadd   v0.4s, v2.4s, v4.4s",
        "uqadd   v1.16b, v3.16b, v5.16b",
        "sqsub   v2.2d, v6.2d, v7.2d",
        "uqsub   v3.8h, v8.8h, v9.8h",
        "shadd   v4.4s, v0.4s, v10.4s",
        "uhadd   v5.4s, v1.4s, v11.4s",
        "srhadd  v6.8h, v2.8h, v12.8h",
        "urhadd  v7.16b, v3.16b, v13.16b",
        "shsub   v8.4s, v4.4s, v5.4s",
        "uhsub   v9.4s, v6.4s, v7.4s",
        "sabd    v10.4s, v8.4s, v9.4s",
        "uabd    v11.8h, v10.8h, v12.8h",
        "saba    v0.4s, v8.4s, v9.4s",
        "uaba    v1.8h, v10.8h, v12.8h",
        "sqxtn   v2.4h, v0.4s",
        "sqxtn2  v2.8h, v4.4s",
        "uqxtn   v3.8b, v2.8h",
        "uqxtn2  v3.16b, v6.8h",
        "sqxtun  v4.2s, v2.2d",
        "sqxtun2 v4.4s, v3.2d",
        "xtn     v5.4h, v8.4s",
        "xtn2    v5.8h, v9.4s",
        "saddl   v10.8h, v1.8b, v2.8b",
        "saddl2  v11.4s, v1.8h, v2.8h",
        "uaddl   v12.2d, v1.2s, v2.2s",
        "uaddl2  v13.8h, v1.16b, v2.16b",
        "saddw   v14.8h, v10.8h, v3.8b",
        "saddw2  v15.4s, v11.4s, v3.8h",
        "uaddw   v16.2d, v12.2d, v3.2s",
        "uaddw2  v17.8h, v13.8h, v3.16b",
        "ssubl   v18.8h, v1.8b, v2.8b",
        "ssubl2  v19.4s, v1.8h, v2.8h",
        "usubl   v20.2d, v1.2s, v2.2s",
        "usubl2  v21.8h, v1.16b, v2.16b",
        "ssubw   v22.8h, v18.8h, v3.8b",
        "ssubw2  v23.4s, v19.4s, v3.8h",
        "usubw   v24.2d, v20.2d, v3.2s",
        "usubw2  v25.8h, v21.8h, v3.16b",
        "smull   v26.8h, v1.8b, v2.8b",
        "smull2  v27.2d, v1.4s, v2.4s",
        "umull   v28.4s, v1.4h, v2.4h",
        "umull2  v29.8h, v1.16b, v2.16b",
        "smlal   v26.8h, v2.8b, v3.8b",
        "smlal2  v27.2d, v2.4s, v3.4s",
        "umlal   v28.4s, v2.4h, v3.4h",
        "umlal2  v29.8h, v2.16b, v3.16b",
        "smlsl   v26.8h, v3.8b, v1.8b",
        "smlsl2  v27.2d, v3.4s, v1.4s",
        "umlsl   v28.4s, v3.4h, v1.4h",
        "umlsl2  v29.8h, v3.16b, v1.16b",
        "sabdl   v10.8h, v1.8b, v2.8b",
        "sabdl2  v11.4s, v1.8h, v2.8h",
        "uabdl   v12.2d, v1.2s, v2.2s",
        "uabdl2  v13.8h, v1.16b, v2.16b",
        "addp    v14.16b, v10.16b, v11.16b",
        "addp    v15.2d, v12.2d, v13.2d",
        "smaxp   v16.16b, v14.16b, v15.16b",
        "sminp   v17.8h, v14.8h, v15.8h",
        "umaxp   v18.4s, v16.4s, v17.4s",
        "uminp   v19.8b, v16.8b, v17.8b",
        "saddlp  v20.8h, v16.16b",
        "uaddlp  v21.4s, v17.8h",
        "sadalp  v20.8h, v18.16b",
        "uadalp  v21.4s, v19.8h",
        "saddlv  h22, v16.16b",
        "saddlv  d23, v18.4s",
        "uaddlv  h24, v19.8b",
        "uaddlv  s25, v17.4h",
        "cmeq    v26.16b, v16.16b, #0",
        "cmgt    v27.8h, v17.8h, #0",
        "cmge    v28.4s, v18.4s, #0",
        "cmlt    v29.2d, v12.2d, #0",
        "cmle    v30.8b, v19.8b, #0",
        "eor     v0.16b, v0.16b, v20.16b",
        "eor     v0.16b, v0.16b, v21.16b",
        "eor     v0.16b, v0.16b, v22.16b",
        "eor     v0.16b, v0.16b, v23.16b",
        "eor     v0.16b, v0.16b, v24.16b",
        "eor     v0.16b, v0.16b, v25.16b",
        "eor     v0.16b, v0.16b, v26.16b",
        "eor     v0.16b, v0.16b, v27.16b",
        "eor     v0.16b, v0.16b, v28.16b",
        "eor     v0.16b, v0.16b, v29.16b",
        "eor     v0.16b, v0.16b, v30.16b",
        # ARMv8.2 NEON vector FP extended (rounding/minmax/pairwise/zero-cmp/cvt) + int MLA/PMUL
        "scvtf   v1.4s, v0.4s",
        "scvtf   v2.4s, v1.4s",
        "scvtf   v3.2d, v2.2d",
        "scvtf   v4.2d, v3.2d",
        "orr     w9, w0, #3",
        "dup     v5.4s, w9",
        "ucvtf   v5.4s, v5.4s",
        "fneg    v2.4s, v2.4s",
        "fdiv    v1.4s, v1.4s, v5.4s",
        "orr     x10, x1, #3",
        "dup     v5.2d, x10",
        "ucvtf   v5.2d, v5.2d",
        "fdiv    v3.2d, v3.2d, v5.2d",
        "fmaxnm  v6.4s, v1.4s, v2.4s",
        "fminnm  v7.2d, v3.2d, v4.2d",
        "faddp   v8.4s, v1.4s, v2.4s",
        "faddp   v9.2d, v3.2d, v4.2d",
        "fmaxp   v10.4s, v6.4s, v8.4s",
        "fminp   v11.2d, v7.2d, v9.2d",
        "fmaxnmp v12.4s, v6.4s, v10.4s",
        "fminnmp v13.2d, v7.2d, v11.2d",
        "facgt   v14.4s, v6.4s, v2.4s",
        "facge   v15.2d, v7.2d, v3.2d",
        "fmulx   v16.4s, v1.4s, v2.4s",
        "fmulx   v17.2d, v3.2d, v4.2d",
        "frintn  v18.4s, v16.4s",
        "frintp  v19.2d, v17.2d",
        "frintm  v20.4s, v16.4s",
        "frintz  v21.2d, v17.2d",
        "frinta  v22.4s, v16.4s",
        "fcmeq   v23.4s, v18.4s, #0.0",
        "fcmgt   v24.2d, v19.2d, #0.0",
        "fcmge   v25.4s, v20.4s, #0.0",
        "fcmlt   v26.2d, v21.2d, #0.0",
        "fcmle   v27.4s, v22.4s, #0.0",
        "fmaxv   s28, v12.4s",
        "fminv   s29, v10.4s",
        "fmaxnmv s30, v8.4s",
        "fminnmv s31, v6.4s",
        "fcvtn   v28.2s, v13.2d",
        "fcvtn2  v28.4s, v11.2d",
        "fcvtl   v29.2d, v28.2s",
        "fcvtl2  v30.2d, v28.4s",
        "mla     v14.4s, v18.4s, v20.4s",
        "mls     v15.8h, v19.8h, v21.8h",
        "pmul    v16.16b, v22.16b, v23.16b",
        "sqdmulh v17.4s, v14.4s, v25.4s",
        "sqrdmulh v18.8h, v15.8h, v27.8h",
        "eor     v0.16b, v0.16b, v12.16b",
        "eor     v0.16b, v0.16b, v13.16b",
        "fcvtn   v28.4h, v6.4s",
        "fcvtn2  v28.8h, v20.4s",
        "fcvtl   v29.4s, v28.4h",
        "fcvtl2  v30.4s, v28.8h",
        "eor     v0.16b, v0.16b, v29.16b",
        "eor     v0.16b, v0.16b, v30.16b",
        "eor     v0.16b, v0.16b, v14.16b",
        "eor     v0.16b, v0.16b, v15.16b",
        "eor     v0.16b, v0.16b, v16.16b",
        "eor     v0.16b, v0.16b, v17.16b",
        "eor     v0.16b, v0.16b, v18.16b",
        "eor     v0.16b, v0.16b, v24.16b",
        "eor     v0.16b, v0.16b, v26.16b",
        "eor     v0.16b, v0.16b, v28.16b",
        "eor     v0.16b, v0.16b, v29.16b",
        "eor     v0.16b, v0.16b, v30.16b",
        "eor     v0.16b, v0.16b, v31.16b",
        # ARMv8.2 NEON indexed-element multiply/FMA & rounding/saturating shift-by-imm (32 ops)
        "fmla    v6.4s, v1.4s, v2.s[2]",
        "fmls    v7.2d, v3.2d, v4.d[1]",
        "fmul    v8.4s, v1.4s, v2.s[3]",
        "fmulx   v9.2d, v3.2d, v4.d[0]",
        "mul     v10.8h, v14.8h, v15.h[5]",
        "mla     v10.4s, v14.4s, v16.s[3]",
        "mls     v10.4h, v14.4h, v15.h[2]",
        "sqdmulh v11.8h, v14.8h, v15.h[7]",
        "sqrdmulh v12.4s, v14.4s, v16.s[1]",
        "smull   v13.4s, v14.4h, v15.h[6]",
        "smull2  v17.2d, v14.4s, v16.s[2]",
        "umull   v18.4s, v14.4h, v15.h[4]",
        "umull2  v19.2d, v14.4s, v16.s[0]",
        "smlal   v13.4s, v14.4h, v15.h[3]",
        "smlal2  v17.2d, v14.4s, v16.s[1]",
        "umlal   v18.4s, v14.4h, v15.h[1]",
        "umlal2  v19.2d, v14.4s, v16.s[3]",
        "smlsl   v13.4s, v15.4h, v14.h[0]",
        "smlsl2  v17.2d, v16.4s, v14.s[2]",
        "umlsl   v18.4s, v15.4h, v14.h[5]",
        "umlsl2  v19.2d, v16.4s, v14.s[1]",
        "sqdmull v20.4s, v14.4h, v15.h[2]",
        "sqdmull2 v21.2d, v14.4s, v16.s[3]",
        "sqdmlal v20.4s, v14.4h, v15.h[7]",
        "sqdmlal2 v21.2d, v14.4s, v16.s[0]",
        "sqdmlsl v20.4s, v15.4h, v14.h[4]",
        "sqdmlsl2 v21.2d, v16.4s, v14.s[2]",
        "srshr   v22.16b, v20.16b, #3",
        "urshr   v23.8h, v21.8h, #5",
        "srsra   v22.4s, v13.4s, #7",
        "ursra   v23.2d, v17.2d, #9",
        "sqshl   v24.16b, v22.16b, #2",
        "uqshl   v25.8h, v23.8h, #4",
        "sqshlu  v26.4s, v20.4s, #3",
        "rshrn   v27.8b, v25.8h, #3",
        "rshrn2  v27.16b, v23.8h, #8",
        "sqshrn  v28.4h, v20.4s, #5",
        "sqshrn2 v28.8h, v13.4s, #16",
        "uqshrn  v29.2s, v19.2d, #9",
        "uqshrn2 v29.4s, v21.2d, #32",
        "sqshrun v30.8b, v25.8h, #4",
        "sqshrun2 v30.16b, v22.8h, #7",
        "sqrshrn v31.4h, v20.4s, #6",
        "sqrshrn2 v31.8h, v18.4s, #15",
        "uqrshrn v24.2s, v19.2d, #11",
        "uqrshrn2 v24.4s, v17.2d, #31",
        "sqrshrun v25.8b, v23.8h, #5",
        "sqrshrun2 v25.16b, v22.8h, #8",
        "eor     v0.16b, v0.16b, v6.16b",
        "eor     v0.16b, v0.16b, v7.16b",
        "eor     v0.16b, v0.16b, v8.16b",
        "eor     v0.16b, v0.16b, v9.16b",
        "eor     v0.16b, v0.16b, v10.16b",
        "eor     v0.16b, v0.16b, v11.16b",
        "eor     v0.16b, v0.16b, v12.16b",
        "eor     v0.16b, v0.16b, v13.16b",
        "eor     v0.16b, v0.16b, v17.16b",
        "eor     v0.16b, v0.16b, v18.16b",
        "eor     v0.16b, v0.16b, v19.16b",
        "eor     v0.16b, v0.16b, v20.16b",
        "eor     v0.16b, v0.16b, v21.16b",
        "eor     v0.16b, v0.16b, v22.16b",
        "eor     v0.16b, v0.16b, v23.16b",
        "eor     v0.16b, v0.16b, v24.16b",
        "eor     v0.16b, v0.16b, v25.16b",
        "eor     v0.16b, v0.16b, v26.16b",
        "eor     v0.16b, v0.16b, v27.16b",
        "eor     v0.16b, v0.16b, v28.16b",
        "eor     v0.16b, v0.16b, v29.16b",
        "eor     v0.16b, v0.16b, v30.16b",
        "eor     v0.16b, v0.16b, v31.16b",
        # ARMv8.0/v8.2/v8.5 directed FP-to-int & FRINTI/X/32/64 (48 ops, isa_fp_cvt.py)
        "scvtf   v5.8h, v22.8h",
        "mov     w9, #0x4200",
        "dup     v6.8h, w9",
        "fdiv    v5.8h, v5.8h, v6.8h",
        "fcvtas  w9, s1",
        "fcvtau  x10, d3",
        "fcvtms  x11, s2",
        "fcvtmu  w12, d4",
        "fcvtns  x13, s1",
        "fcvtnu  w14, d3",
        "fcvtps  w15, s2",
        "fcvtpu  x16, d4",
        "eor     x0, x0, x9",
        "eor     x1, x1, x10",
        "eor     x2, x2, x11",
        "eor     x3, x3, x12",
        "eor     x4, x4, x13",
        "eor     x5, x5, x14",
        "eor     x6, x6, x15",
        "eor     x7, x7, x16",
        "fcvtas  w9, h5",
        "fcvtau  x10, h5",
        "fcvtms  x11, h5",
        "fcvtmu  w12, h5",
        "fcvtns  x13, h5",
        "fcvtnu  w14, h5",
        "fcvtps  w15, h5",
        "fcvtpu  x16, h5",
        "eor     x0, x0, x9",
        "eor     x1, x1, x10",
        "eor     x2, x2, x11",
        "eor     x3, x3, x12",
        "eor     x4, x4, x13",
        "eor     x5, x5, x14",
        "eor     x6, x6, x15",
        "eor     x7, x7, x16",
        "frinti  s6, s1",
        "frintx  d7, d3",
        "frinti  h8, h5",
        "frintx  h9, h5",
        "frint32z s10, s1",
        "frint32x d11, d3",
        "frint64z s12, s2",
        "frint64x d13, d4",
        "fcvtas  v14.4s, v1.4s",
        "fcvtau  v15.2d, v3.2d",
        "fcvtms  v16.4s, v2.4s",
        "fcvtmu  v17.2d, v4.2d",
        "fcvtns  v18.4s, v1.4s",
        "fcvtnu  v19.2d, v3.2d",
        "fcvtps  v20.4s, v2.4s",
        "fcvtpu  v21.2d, v4.2d",
        "frinti  v22.4s, v1.4s",
        "frintx  v23.2d, v3.2d",
        "frint32z v24.4s, v1.4s",
        "frint32x v25.2d, v3.2d",
        "frint64z v26.4s, v2.4s",
        "frint64x v27.2d, v4.2d",
        "eor     v0.16b, v0.16b, v6.16b",
        "eor     v0.16b, v0.16b, v7.16b",
        "eor     v0.16b, v0.16b, v8.16b",
        "eor     v0.16b, v0.16b, v9.16b",
        "eor     v0.16b, v0.16b, v10.16b",
        "eor     v0.16b, v0.16b, v11.16b",
        "eor     v0.16b, v0.16b, v12.16b",
        "eor     v0.16b, v0.16b, v13.16b",
        "eor     v0.16b, v0.16b, v14.16b",
        "eor     v0.16b, v0.16b, v15.16b",
        "eor     v0.16b, v0.16b, v16.16b",
        "eor     v0.16b, v0.16b, v17.16b",
        "eor     v0.16b, v0.16b, v18.16b",
        "eor     v0.16b, v0.16b, v19.16b",
        "eor     v0.16b, v0.16b, v20.16b",
        "eor     v0.16b, v0.16b, v21.16b",
        "eor     v0.16b, v0.16b, v22.16b",
        "eor     v0.16b, v0.16b, v23.16b",
        "eor     v0.16b, v0.16b, v24.16b",
        "eor     v0.16b, v0.16b, v25.16b",
        "eor     v0.16b, v0.16b, v26.16b",
        "eor     v0.16b, v0.16b, v27.16b",
        "fcvtas  v14.8h, v5.8h",
        "fcvtau  v15.4h, v5.4h",
        "fcvtms  v16.8h, v5.8h",
        "fcvtmu  v17.4h, v5.4h",
        "fcvtns  v18.8h, v5.8h",
        "fcvtnu  v19.4h, v5.4h",
        "fcvtps  v20.8h, v5.8h",
        "fcvtpu  v21.4h, v5.4h",
        "frinti  v22.8h, v5.8h",
        "frintx  v23.4h, v5.4h",
        "eor     v0.16b, v0.16b, v14.16b",
        "eor     v0.16b, v0.16b, v15.16b",
        "eor     v0.16b, v0.16b, v16.16b",
        "eor     v0.16b, v0.16b, v17.16b",
        "eor     v0.16b, v0.16b, v18.16b",
        "eor     v0.16b, v0.16b, v19.16b",
        "eor     v0.16b, v0.16b, v20.16b",
        "eor     v0.16b, v0.16b, v21.16b",
        "eor     v0.16b, v0.16b, v22.16b",
        "eor     v0.16b, v0.16b, v23.16b",
    ]


def _eval_concrete_with_calls(
    func: FuncImage,
    all_funcs: Dict[str, FuncImage],
    state_bytes: bytes,
    seen_ops: Set[str],
) -> bytes:
    """Execute func concretely under our Z3 operational semantics, recording every decoded op."""
    base = 0x10000
    sp0 = bv64(0x70000000)
    regs = {r: bv64(0) for r in range(31)}
    regs[0] = bv64(base)
    vregs = {r: bv128(0) for r in range(32)}
    mem = SymMem(z3.K(BV64, z3.BitVecVal(0, 8)))
    for i, b in enumerate(state_bytes):
        mem = mem.store(bv64(base + i), z3.BitVecVal(b, 8), 1)
    st = SymState(
        regs=regs, sp=sp0,
        n=z3.BoolVal(False), z=z3.BoolVal(False),
        c=z3.BoolVal(False), v=z3.BoolVal(False),
        mem=mem, pc=func.start_addr, path_conds=[],
        regions=[MemRegion("state", bv64(base), bv64(len(state_bytes)), writable=True)],
        stack_top=sp0, stack_limit=256, vregs=vregs,
    )
    ro_regions = mount_rodata(st, func, concrete_base=0x01000000)
    st.regions.extend(ro_regions)
    st.sync_mem_conds()

    def _run_callee(cst: SymState, target: str, obs: list) -> None:
        callee = all_funcs[target]
        saved_pc = cst.pc
        cst.pc = callee.start_addr
        for _ in range(200):
            w, rel = callee.insns[cst.pc]
            ins = decode_aarch64(w, cst.pc)
            seen_ops.add(ins.op)
            nxts = step_insn(cst, ins, rel, callee, None, obs)
            if nxts and nxts[0][0] == "ret":
                cst.pc = saved_pc
                return
            cst = nxts[0][1]
        raise AssertionError(f"callee {target} exceeded concrete step bound")

    obligations: list = []
    for _ in range(2000):
        word, reloc = func.insns[st.pc]
        insn = decode_aarch64(word, st.pc)
        seen_ops.add(insn.op)
        nexts = step_insn(st, insn, reloc, func, _run_callee, obligations)
        if nexts and nexts[0][0] == "ret":
            ret_st = nexts[0][1]
            out = bytearray()
            for off in range(0, _STATE_SIZE, 8):
                val = z3.simplify(load_le(ret_st.mem, bv64(base + off), 8)).as_long()
                out.extend(val.to_bytes(8, "little"))
            return bytes(out)
        chosen = None
        for _, cand in nexts:
            if not cand.path_conds:
                chosen = cand
                break
            s = z3.SolverFor("QF_BV")
            s.add(*cand.path_conds)
            if s.check() == z3.sat:
                chosen = cand
                break
        if chosen is None:
            raise AssertionError(f"fuzz concrete execution dead-ended in {func.name}")
        st = chosen
    raise AssertionError(f"fuzz concrete execution exceeded step bound in {func.name}")


def run_isa_opcode_fuzzer(
    td: Path, include_dir: Path, rng: random.Random, rounds: int = 3
) -> Tuple[int, int]:
    """Generate random instruction blocks covering 100% of opcodes and fuzz against real CPU."""
    asm_parts = [
        '#include "mako/abi.inc"',
        "FN_BEGIN fuzz_helper_mix",
        "    eor     x0, x0, x1, ror #7",
        "    add     x0, x0, #0x42",
        "    ret",
        "FN_END fuzz_helper_mix",
    ]
    fn_names: List[str] = []
    for i in range(rounds):
        n_alu = f"fuzz_alu_{i}"
        asm_parts.append(_wrap_harness(n_alu, _gen_int_alu_body(rng, i)))
        fn_names.append(n_alu)

        n_bm = f"fuzz_bmem_{i}"
        bm_body, bm_tail = _gen_branch_mem_body(rng, i)
        asm_parts.append(_wrap_harness(n_bm, bm_body, bm_tail))
        fn_names.append(n_bm)

        n_nc = f"fuzz_neon_{i}"
        asm_parts.append(_wrap_harness(n_nc, _gen_neon_crypto_body(rng)))
        fn_names.append(n_nc)

    asm_parts.extend([
        "SECTION_RODATA",
        ".p2align 3",
        ".Lfuzz_ro:",
        "    .quad 0x13579bdf2468ace0",
        "    .quad 0xfedcba9876543210",
    ])

    src = td / "isa_fuzz.S"
    obj = td / "isa_fuzz.o"
    dylib = td / "libisa_fuzz.dylib"
    src.write_text("\n\n".join(asm_parts) + "\n")
    subprocess.check_call([
        "clang", "-arch", "arm64", "-march=armv8.5-a+sha3+crypto+crc+lse+pauth+bti+dotprod+fp16",
        f"-I{include_dir}", "-c", str(src), "-o", str(obj),
    ])
    subprocess.check_call(["clang", "-arch", "arm64", "-shared", str(obj), "-o", str(dylib)])
    lib = ctypes.CDLL(str(dylib))
    funcs = load_object(obj)

    edge_vals = [
        0, 1, (1 << 64) - 1, 1 << 63, (1 << 63) - 1,
        0x80000000, 0x7FFFFFFF, 0xFFFFFFFF,
    ]
    seen_ops: Set[str] = set()
    checks = 0
    for fn_name in fn_names:
        c_fn: Callable = getattr(lib, fn_name)
        c_fn.argtypes = [ctypes.c_char_p]
        for trial in range(4):
            buf = bytearray(_STATE_SIZE)
            for j in range(8):
                val = edge_vals[(trial + j) % len(edge_vals)] if trial == 0 else rng.getrandbits(64)
                buf[j * 8 : (j + 1) * 8] = val.to_bytes(8, "little")
            for k in range(_SCRATCH_OFF, _STATE_SIZE):
                buf[k] = rng.getrandbits(8)
            hw_buf = ctypes.create_string_buffer(bytes(buf), _STATE_SIZE)
            c_fn(hw_buf)
            sem_out = _eval_concrete_with_calls(funcs[fn_name], funcs, bytes(buf), seen_ops)
            assert hw_buf.raw == sem_out, (
                f"ISA fuzz mismatch in {fn_name} trial={trial}:\n"
                f"  hw ={hw_buf.raw.hex()}\n  sem={sem_out.hex()}"
            )
            checks += 1

    missing_ops = sorted(REQUIRED_FUZZ_OPS - seen_ops)
    assert not missing_ops, f"ISA fuzzer missed opcodes: {missing_ops}"
    return checks, len(seen_ops)
