"""ARMv8.1/v8.2 Crypto & Checksum ISA extension: CRC32/CRC32C, AES, PMULL/PMULL2, SHA-512."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import BV8, SymState, bv32, bv64
from obj_loader import FuncImage, Reloc

CRYPTO_EXT_OPS = frozenset({
    "CRC32B", "CRC32H", "CRC32W", "CRC32X",
    "CRC32CB", "CRC32CH", "CRC32CW", "CRC32CX",
    "AESE", "AESD", "AESMC", "AESIMC",
    "PMULL", "PMULL2",
    "SHA512H", "SHA512H2", "SHA512SU0", "SHA512SU1",
})

# Standard FIPS 197 AES forward and inverse S-boxes.
_AES_SBOX: Tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_AES_INV_SBOX: Tuple[int, ...] = tuple(
    {v: i for i, v in enumerate(_AES_SBOX)}[j] for j in range(256)
)

_SHIFT_ROWS: Tuple[int, ...] = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)
_INV_SHIFT_ROWS: Tuple[int, ...] = (0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3)

_SBOX_ARR_CACHE: Dict[str, z3.ArrayRef] = {}


def _sbox_array(key: str, table: Tuple[int, ...]) -> z3.ArrayRef:
    arr = _SBOX_ARR_CACHE.get(key)
    if arr is None:
        arr = z3.K(BV8, z3.BitVecVal(0, 8))
        for i, v in enumerate(table):
            if v != 0:
                arr = z3.Store(arr, z3.BitVecVal(i, 8), z3.BitVecVal(v, 8))
        _SBOX_ARR_CACHE[key] = arr
    return arr


def _sub_byte(b: z3.BitVecRef, key: str, table: Tuple[int, ...]) -> z3.BitVecRef:
    bs = z3.simplify(b)
    if z3.is_bv_value(bs):
        return z3.BitVecVal(table[bs.as_long()], 8)
    return z3.Select(_sbox_array(key, table), bs)


def _xtime(b: z3.BitVecRef) -> z3.BitVecRef:
    hi = z3.Extract(7, 7, b) == z3.BitVecVal(1, 1)
    return (b << z3.BitVecVal(1, 8)) ^ z3.If(hi, z3.BitVecVal(0x1B, 8), z3.BitVecVal(0, 8))


def _xtime_int(x: int) -> int:
    return ((x << 1) ^ (0x1B if (x & 0x80) else 0)) & 0xFF


def _aes_mix_columns(v: z3.BitVecRef, inv: bool) -> z3.BitVecRef:
    vs = z3.simplify(v)
    if z3.is_bv_value(vs):
        raw = vs.as_long().to_bytes(16, "little")
        out_b = bytearray(16)
        for c in range(4):
            s0, s1, s2, s3 = raw[c * 4 : c * 4 + 4]
            if not inv:
                x0, x1, x2, x3 = (_xtime_int(s) for s in (s0, s1, s2, s3))
                out_b[c * 4 + 0] = x0 ^ x1 ^ s1 ^ s2 ^ s3
                out_b[c * 4 + 1] = s0 ^ x1 ^ x2 ^ s2 ^ s3
                out_b[c * 4 + 2] = s0 ^ s1 ^ x2 ^ x3 ^ s3
                out_b[c * 4 + 3] = x0 ^ s0 ^ s1 ^ s2 ^ x3
            else:
                def _c4(s: int) -> Tuple[int, int, int, int]:
                    m2 = _xtime_int(s)
                    m4 = _xtime_int(m2)
                    m8 = _xtime_int(m4)
                    return m8 ^ m4 ^ m2, m8 ^ m2 ^ s, m8 ^ m4 ^ s, m8 ^ s
                e0, b0, d0, n0 = _c4(s0)
                e1, b1, d1, n1 = _c4(s1)
                e2, b2, d2, n2 = _c4(s2)
                e3, b3, d3, n3 = _c4(s3)
                out_b[c * 4 + 0] = e0 ^ b1 ^ d2 ^ n3
                out_b[c * 4 + 1] = n0 ^ e1 ^ b2 ^ d3
                out_b[c * 4 + 2] = d0 ^ n1 ^ e2 ^ b3
                out_b[c * 4 + 3] = b0 ^ d1 ^ n2 ^ e3
        return z3.BitVecVal(int.from_bytes(out_b, "little"), 128)
    b = [z3.Extract(i * 8 + 7, i * 8, vs) for i in range(16)]
    out: List[z3.BitVecRef] = [z3.BitVecVal(0, 8)] * 16
    for c in range(4):
        s0, s1, s2, s3 = b[c * 4], b[c * 4 + 1], b[c * 4 + 2], b[c * 4 + 3]
        if not inv:
            x0, x1, x2, x3 = _xtime(s0), _xtime(s1), _xtime(s2), _xtime(s3)
            out[c * 4 + 0] = x0 ^ (x1 ^ s1) ^ s2 ^ s3
            out[c * 4 + 1] = s0 ^ x1 ^ (x2 ^ s2) ^ s3
            out[c * 4 + 2] = s0 ^ s1 ^ x2 ^ (x3 ^ s3)
            out[c * 4 + 3] = (x0 ^ s0) ^ s1 ^ s2 ^ x3
        else:
            def _m248(x: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
                m2 = _xtime(x)
                m4 = _xtime(m2)
                return m2, m4, _xtime(m4)

            m2_0, m4_0, m8_0 = _m248(s0)
            m2_1, m4_1, m8_1 = _m248(s1)
            m2_2, m4_2, m8_2 = _m248(s2)
            m2_3, m4_3, m8_3 = _m248(s3)
            e0, b0, d0, n0 = m8_0 ^ m4_0 ^ m2_0, m8_0 ^ m2_0 ^ s0, m8_0 ^ m4_0 ^ s0, m8_0 ^ s0
            e1, b1, d1, n1 = m8_1 ^ m4_1 ^ m2_1, m8_1 ^ m2_1 ^ s1, m8_1 ^ m4_1 ^ s1, m8_1 ^ s1
            e2, b2, d2, n2 = m8_2 ^ m4_2 ^ m2_2, m8_2 ^ m2_2 ^ s2, m8_2 ^ m4_2 ^ s2, m8_2 ^ s2
            e3, b3, d3, n3 = m8_3 ^ m4_3 ^ m2_3, m8_3 ^ m2_3 ^ s3, m8_3 ^ m4_3 ^ s3, m8_3 ^ s3
            out[c * 4 + 0] = e0 ^ b1 ^ d2 ^ n3
            out[c * 4 + 1] = n0 ^ e1 ^ b2 ^ d3
            out[c * 4 + 2] = d0 ^ n1 ^ e2 ^ b3
            out[c * 4 + 3] = b0 ^ d1 ^ n2 ^ e3
    return z3.Concat(*reversed(out))


def _poly_mul(a: z3.BitVecRef, b: z3.BitVecRef, width: int) -> z3.BitVecRef:
    a_s, b_s = z3.simplify(a), z3.simplify(b)
    if z3.is_bv_value(a_s) and z3.is_bv_value(b_s):
        av, bv = a_s.as_long(), b_s.as_long()
        acc_i = 0
        for i in range(width):
            if (bv >> i) & 1:
                acc_i ^= av << i
        return z3.BitVecVal(acc_i, width * 2)
    a_ext = z3.ZeroExt(width, a_s)
    zero = z3.BitVecVal(0, width * 2)
    acc = zero
    for i in range(width):
        bit = z3.Extract(i, i, b_s) == z3.BitVecVal(1, 1)
        term = a_ext if i == 0 else (a_ext << z3.BitVecVal(i, width * 2))
        acc = acc ^ z3.If(bit, term, zero)
    return acc


def _sha512_S0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 28) ^ z3.RotateRight(x, 34) ^ z3.RotateRight(x, 39)


def _sha512_S1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 14) ^ z3.RotateRight(x, 18) ^ z3.RotateRight(x, 41)


def _sha512_s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 1) ^ z3.RotateRight(x, 8) ^ z3.LShR(x, bv64(7))


def _sha512_s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 19) ^ z3.RotateRight(x, 61) ^ z3.LShR(x, bv64(6))


def _ch64(x: z3.BitVecRef, y: z3.BitVecRef, z: z3.BitVecRef) -> z3.BitVecRef:
    return (x & y) ^ (~x & z)


def _maj64(x: z3.BitVecRef, y: z3.BitVecRef, z: z3.BitVecRef) -> z3.BitVecRef:
    return (x & y) | ((x | y) & z)


def decode_crypto_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8.1/v8.2 CRC32/CRC32C, AES, PMULL/PMULL2, and SHA-512 instructions."""
    # CRC32{B,H,W,X} and CRC32C{B,H,W,X} (Data-processing 2-source: codes 16..23)
    if (w & 0x5FE00000) == 0x1AC00000:
        sf = (w >> 31) & 1
        code = (w >> 10) & 0x3F
        crc_map = {
            (0, 16): ("CRC32B", 1), (0, 17): ("CRC32H", 2),
            (0, 18): ("CRC32W", 4), (1, 19): ("CRC32X", 8),
            (0, 20): ("CRC32CB", 1), (0, 21): ("CRC32CH", 2),
            (0, 22): ("CRC32CW", 4), (1, 23): ("CRC32CX", 8),
        }
        hit = crc_map.get((sf, code))
        if hit is not None:
            op, sz = hit
            return Insn(
                op=op, sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=sz, raw=w,
            )

    # AES: AESE, AESD, AESMC, AESIMC
    aes_map = {
        0x4E284800: "AESE",
        0x4E285800: "AESD",
        0x4E286800: "AESMC",
        0x4E287800: "AESIMC",
    }
    aes_op = aes_map.get(w & 0xFFFFFC00)
    if aes_op is not None:
        return Insn(op=aes_op, rd=w & 0x1F, rn=(w >> 5) & 0x1F, raw=w)

    # PMULL / PMULL2 (.8B->.8H when sz==0, .1D->.1Q when sz==3)
    if (w & 0xBF20FC00) == 0x0E20E000:
        sz = (w >> 22) & 3
        if sz in (0, 3):
            q = (w >> 30) & 1
            return Insn(
                op="PMULL2" if q else "PMULL", sf=q, rd=w & 0x1F,
                rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, size=(8 if sz == 3 else 1), raw=w,
            )

    # ARMv8.2 SHA-512: SHA512H, SHA512H2, SHA512SU0, SHA512SU1
    if (w & 0xFFE0FC00) == 0xCE608000:
        return Insn(op="SHA512H", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)
    if (w & 0xFFE0FC00) == 0xCE608400:
        return Insn(op="SHA512H2", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)
    if (w & 0xFFFFFC00) == 0xCEC08000:
        return Insn(op="SHA512SU0", rd=w & 0x1F, rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFE0FC00) == 0xCE608800:
        return Insn(op="SHA512SU1", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)

    return None


def step_crypto_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one CRC32/AES/PMULL/SHA512 extension instruction symbolically."""
    op = insn.op
    if op not in CRYPTO_EXT_OPS:
        return None
    next_pc = st.pc + 4

    if op.startswith("CRC32"):
        poly_i = 0x82F63B78 if op.startswith("CRC32C") else 0xEDB88320
        crc = z3.simplify(st.read_reg(insn.rn, 0))
        nbits = insn.size * 8
        src = z3.simplify(st.read_reg(insn.rm, 1 if insn.size == 8 else 0))
        if z3.is_bv_value(crc) and z3.is_bv_value(src):
            cv = crc.as_long()
            sv = src.as_long()
            for bi in range(nbits):
                lsb_i = (cv ^ (sv >> bi)) & 1
                cv = (cv >> 1) ^ (poly_i if lsb_i else 0)
            st.write_reg(insn.rd, bv32(cv), 0)
            st.pc = next_pc
            return [("next", st)]
        poly = bv32(poly_i)
        for bi in range(nbits):
            in_b = z3.Extract(bi, bi, src)
            lsb = z3.Extract(0, 0, crc) ^ in_b
            crc = z3.LShR(crc, bv32(1)) ^ z3.If(lsb == z3.BitVecVal(1, 1), poly, bv32(0))
        st.write_reg(insn.rd, crc, 0)
        st.pc = next_pc
        return [("next", st)]

    if op in ("AESE", "AESD"):
        mixed = st.read_vreg(insn.rd) ^ st.read_vreg(insn.rn)
        src_b = [z3.Extract(i * 8 + 7, i * 8, mixed) for i in range(16)]
        perm = _SHIFT_ROWS if op == "AESE" else _INV_SHIFT_ROWS
        sbox_key = "sbox" if op == "AESE" else "inv_sbox"
        sbox_tbl = _AES_SBOX if op == "AESE" else _AES_INV_SBOX
        out_b = [_sub_byte(src_b[perm[i]], sbox_key, sbox_tbl) for i in range(16)]
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_b)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("AESMC", "AESIMC"):
        res = _aes_mix_columns(st.read_vreg(insn.rn), inv=(op == "AESIMC"))
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op in ("PMULL", "PMULL2"):
        vn = st.read_vreg(insn.rn)
        vm = st.read_vreg(insn.rm)
        lo_bit = 64 if op == "PMULL2" else 0
        an = z3.Extract(lo_bit + 63, lo_bit, vn)
        bm = z3.Extract(lo_bit + 63, lo_bit, vm)
        if insn.size == 8:
            res = _poly_mul(an, bm, 64)
        else:
            lanes = [
                _poly_mul(z3.Extract(i * 8 + 7, i * 8, an), z3.Extract(i * 8 + 7, i * 8, bm), 8)
                for i in range(8)
            ]
            res = z3.Concat(*reversed(lanes))
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA512H":
        vd, vn, vm = st.read_vreg(insn.rd), st.read_vreg(insn.rn), st.read_vreg(insn.rm)
        d0, d1 = z3.Extract(63, 0, vd), z3.Extract(127, 64, vd)
        n0, n1 = z3.Extract(63, 0, vn), z3.Extract(127, 64, vn)
        m0, m1 = z3.Extract(63, 0, vm), z3.Extract(127, 64, vm)
        r1 = _ch64(m1, n0, n1) + _sha512_S1(m1) + d1
        t = r1 + m0
        r0 = _ch64(t, m1, n0) + _sha512_S1(t) + d0
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA512H2":
        vd, vn, vm = st.read_vreg(insn.rd), st.read_vreg(insn.rn), st.read_vreg(insn.rm)
        d0, d1 = z3.Extract(63, 0, vd), z3.Extract(127, 64, vd)
        n0 = z3.Extract(63, 0, vn)
        m0, m1 = z3.Extract(63, 0, vm), z3.Extract(127, 64, vm)
        r1 = _maj64(n0, m0, m1) + _sha512_S0(m0) + d1
        r0 = _maj64(r1, m1, m0) + _sha512_S0(r1) + d0
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA512SU0":
        vd, vn = st.read_vreg(insn.rd), st.read_vreg(insn.rn)
        d0, d1 = z3.Extract(63, 0, vd), z3.Extract(127, 64, vd)
        n0 = z3.Extract(63, 0, vn)
        r0 = d0 + _sha512_s0(d1)
        r1 = d1 + _sha512_s0(n0)
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA512SU1":
        vd, vn, vm = st.read_vreg(insn.rd), st.read_vreg(insn.rn), st.read_vreg(insn.rm)
        d0, d1 = z3.Extract(63, 0, vd), z3.Extract(127, 64, vd)
        n0, n1 = z3.Extract(63, 0, vn), z3.Extract(127, 64, vn)
        m0, m1 = z3.Extract(63, 0, vm), z3.Extract(127, 64, vm)
        r0 = d0 + m0 + _sha512_s1(n0)
        r1 = d1 + m1 + _sha512_s1(n1)
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    return None

decode_ext_insn = decode_crypto_ext
step_ext_insn = step_crypto_ext
