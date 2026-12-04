"""Formal Z3 specifications for AWS Nitro DER X.509 & M-01/M-02 attestation verifier."""

import z3
from aarch64_sem import (
    MemRegion,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_CRYPTO = bv64(-15)

DTLV_SIZE = 32
DTLV_TAG = 0
DTLV_VAL_OFF = 8
DTLV_VAL_LEN = 16
DTLV_TOTAL_LEN = 24

DER_TAG_BOOLEAN = 0x01
DER_TAG_INTEGER = 0x02
DER_TAG_BIT_STRING = 0x03
DER_TAG_OCTET_STRING = 0x04
DER_TAG_OID = 0x06
DER_TAG_UTCTIME = 0x17
DER_TAG_GENTIME = 0x18
DER_TAG_SEQUENCE = 0x30
DER_TAG_CTX0 = 0xA0
DER_TAG_CTX3 = 0xA3

X509_FL_SIG_P384_SHA384 = 1
X509_FL_SPKI_EC_P384 = 2
X509_FL_HAS_BC = 4
X509_FL_IS_CA = 8
X509_FL_HAS_PATHLEN = 16
X509_FL_HAS_KU = 32
X509_FL_KU_DIGSIG = 64
X509_FL_KU_CERTSIGN = 128

X509_MAX_EXTS = 64
X509_MAX_TBS_OPT = 4
X509_P384_PUBKEY_LEN = 97

X509_SIZE = 128
X509_TBS_OFF = 0
X509_TBS_LEN = 8
X509_ISSUER_OFF = 16
X509_ISSUER_LEN = 24
X509_SUBJECT_OFF = 32
X509_SUBJECT_LEN = 40
X509_NOT_BEFORE = 48
X509_NOT_AFTER = 56
X509_PUBKEY_OFF = 64
X509_PUBKEY_LEN = 72
X509_SIG_OFF = 80
X509_SIG_LEN = 88
X509_FLAGS = 96
X509_PATH_LEN_MAX = 104
X509_DER_PTR = 112
X509_DER_LEN = 120

NDOC_SIZE = 128
NDOC_MAX_CABUNDLE = 32
NDOC_MAX_CERT_LEN = 1024
NDOC_MAX_PCRS = 32
NDOC_MAX_PCR_IDX = 31
NDOC_MAX_PUBKEY_LEN = 1024
NDOC_MAX_USER_DATA = 512
NDOC_MAX_NONCE = 512

_BUF = bv64(0x4000_0000)
_BUF_CAP = 0x10000
_OUT = bv64(0x4010_0000)
_C_BASE = bv64(0x4020_0000)
_D_BASE = bv64(0x4030_0000)
_E_BASE = bv64(0x4040_0000)
_F_BASE = bv64(0x4050_0000)


def _in_buf(base, cap, addr, n):
    end = addr + n
    return z3.And(
        z3.UGE(addr, base),
        z3.UGE(end, addr),
        z3.ULE(end, base + bv64(cap)),
    )


def _guard(st, cond):
    if not st.path_conds:
        return cond
    return z3.Implies(z3.And(*st.path_conds), cond)


def _frame_inv(entry, st, frame_sz, save_regs):
    conds = [
        st.sp == entry.sp - bv64(frame_sz),
        load_le(st.mem, st.sp, 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    for off, reg in save_regs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[reg])
    return conds


def _model_der_read_tlv(st, obligations, buf_base, buf_cap, tag):
    ptr = st.regs[0]
    n = st.regs[1]
    out_ptr = st.regs[2]
    obligations.append(
        (f"{tag}_buf_bounds", _guard(st, _in_buf(buf_base, buf_cap, ptr, n)))
    )
    check_mem_access(st, out_ptr, DTLV_SIZE, True, obligations, "cma_1")
    clobber_caller_saved(st, tag)
    rc = z3.BitVec(f"{tag}_rc", 64)
    t_tag = z3.BitVec(f"{tag}_tag", 64)
    v_off = z3.BitVec(f"{tag}_voff", 64)
    v_len = z3.BitVec(f"{tag}_vlen", 64)
    tot = v_off + v_len
    ok = rc == MAKO_OK
    st.path_conds.append(z3.Or(ok, rc == MAKO_ERR_INVALID))
    st.path_conds.append(
        z3.Implies(
            ok,
            z3.And(
                z3.ULE(t_tag, bv64(0xFF)),
                z3.UGE(v_off, bv64(2)),
                z3.ULE(v_off, bv64(4)),
                z3.UGE(tot, v_off),
                z3.ULE(tot, n),
            ),
        )
    )
    st.mem = store_le(st.mem, out_ptr + bv64(DTLV_TAG), t_tag, 8)
    st.mem = store_le(st.mem, out_ptr + bv64(DTLV_VAL_OFF), v_off, 8)
    st.mem = store_le(st.mem, out_ptr + bv64(DTLV_VAL_LEN), v_len, 8)
    st.mem = store_le(st.mem, out_ptr + bv64(DTLV_TOTAL_LEN), tot, 8)
    st.regs[0] = rc


# ---------------------------------------------------------------------------
# 1. mako_der_read_tlv
# ---------------------------------------------------------------------------
def _setup_der_read_tlv(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("buf", _BUF, bv64(_BUF_CAP), False),
            MemRegion("out", _OUT, bv64(DTLV_SIZE), True),
        ]
    )


def _post_der_read_tlv(entry, st):
    buf = entry.regs[0]
    n = entry.regs[1]
    out = entry.regs[2]
    b0 = z3.ZeroExt(56, load_le(entry.mem, buf, 1))
    b1 = z3.ZeroExt(56, load_le(entry.mem, buf + bv64(1), 1))
    b2 = z3.ZeroExt(56, load_le(entry.mem, buf + bv64(2), 1))
    b3 = z3.ZeroExt(56, load_le(entry.mem, buf + bv64(3), 1))

    is_short = z3.And(z3.UGE(n, bv64(2)), z3.ULT(b1, bv64(0x80)))
    is_l1 = z3.And(
        z3.UGE(n, bv64(3)), b1 == bv64(0x81), z3.UGE(b2, bv64(0x80))
    )
    len2 = (b2 << bv64(8)) | b3
    is_l2 = z3.And(
        z3.UGE(n, bv64(4)), b1 == bv64(0x82), z3.UGE(len2, bv64(0x100))
    )
    voff = z3.If(is_short, bv64(2), z3.If(is_l1, bv64(3), bv64(4)))
    vlen = z3.If(is_short, b1, z3.If(is_l1, b2, len2))
    tot = voff + vlen
    valid = z3.And(z3.Or(is_short, is_l1, is_l2), z3.ULE(tot, n))
    return z3.If(
        valid,
        z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, out + bv64(DTLV_TAG), 8) == b0,
            load_le(st.mem, out + bv64(DTLV_VAL_OFF), 8) == voff,
            load_le(st.mem, out + bv64(DTLV_VAL_LEN), 8) == vlen,
            load_le(st.mem, out + bv64(DTLV_TOTAL_LEN), 8) == tot,
        ),
        st.regs[0] == MAKO_ERR_INVALID,
    )


register_spec(
    ProofSpec(
        name="mako_der_read_tlv",
        setup=_setup_der_read_tlv,
        postcond=_post_der_read_tlv,
    )
)


# ---------------------------------------------------------------------------
# 2. mako_der_parse_2dec
# ---------------------------------------------------------------------------
def _setup_parse_2dec(st):
    st.regs[0] = _BUF
    st.regions.append(MemRegion("p", _BUF, bv64(2), False))


def _post_parse_2dec(entry, st):
    b0 = z3.ZeroExt(56, load_le(entry.mem, entry.regs[0], 1))
    b1 = z3.ZeroExt(56, load_le(entry.mem, entry.regs[0] + bv64(1), 1))
    d0 = b0 - bv64(ord("0"))
    d1 = b1 - bv64(ord("0"))
    ok = z3.And(z3.ULE(d0, bv64(9)), z3.ULE(d1, bv64(9)))
    return st.regs[0] == z3.If(ok, d0 * bv64(10) + d1, bv64(-1))


register_spec(
    ProofSpec(
        name="mako_der_parse_2dec",
        setup=_setup_parse_2dec,
        postcond=_post_parse_2dec,
    )
)


# ---------------------------------------------------------------------------
# 3. mako_der_parse_hms
# ---------------------------------------------------------------------------
def _setup_parse_hms(st):
    st.regs[0] = _BUF
    st.regions.append(MemRegion("p", _BUF, bv64(6), False))


def _call_parse_hms(st, target, obligations):
    if target == "mako_der_parse_2dec":
        p = st.regs[0]
        check_mem_access(st, p, 2, False, obligations, "cma_2")
        clobber_caller_saved(st, "hms_2d")
        v = z3.BitVec(f"hms_2d_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(z3.ULE(v, bv64(99)), v == bv64(-1)))
        st.regs[0] = v
        return True
    return False


def _post_parse_hms(entry, st):
    r = st.regs[0]
    return z3.Or(z3.ULE(r, bv64(86399)), r == bv64(-1))


register_spec(
    ProofSpec(
        name="mako_der_parse_hms",
        setup=_setup_parse_hms,
        call_handler=_call_parse_hms,
        postcond=_post_parse_hms,
    )
)


# ---------------------------------------------------------------------------
# 4. mako_der_parse_time
# ---------------------------------------------------------------------------
def _setup_parse_time(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("tlv", _BUF, bv64(_BUF_CAP), False),
            MemRegion("out", _OUT, bv64(8), True),
        ]
    )


def _call_parse_time(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"pt_tlv_{idx}")
        return True
    if target == "mako_der_parse_2dec":
        check_mem_access(st, st.regs[0], 2, False, obligations, "cma_3")
        clobber_caller_saved(st, f"pt_2d_{idx}")
        v = z3.BitVec(f"pt_2d_{idx}", 64)
        st.path_conds.append(z3.Or(z3.ULE(v, bv64(99)), v == bv64(-1)))
        st.regs[0] = v
        return True
    if target == "mako_rfc3339_days_from_civil":
        clobber_caller_saved(st, f"pt_dfc_{idx}")
        d = z3.BitVec(f"pt_dfc_{idx}", 64)
        st.regs[0] = d
        return True
    if target == "mako_der_parse_hms":
        check_mem_access(st, st.regs[0], 6, False, obligations, "cma_4")
        clobber_caller_saved(st, f"pt_hms_{idx}")
        v = z3.BitVec(f"pt_hms_{idx}", 64)
        st.path_conds.append(z3.Or(z3.ULE(v, bv64(86399)), v == bv64(-1)))
        st.regs[0] = v
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_der_parse_time",
        setup=_setup_parse_time,
        call_handler=_call_parse_time,
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 5. mako_x509_match_oid_p384_sig
# ---------------------------------------------------------------------------
def _setup_match_oid_p384(st):
    st.regs[0] = _BUF
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.append(MemRegion("alg", _BUF, bv64(_BUF_CAP), False))


def _post_match_oid_p384(entry, st):
    w0 = load_le(entry.mem, entry.regs[0], 8)
    h1 = load_le(entry.mem, entry.regs[0] + bv64(8), 2)
    eq = z3.And(
        entry.regs[1] == bv64(10),
        w0 == bv64(0x043DCE48862A0806),
        h1 == z3.BitVecVal(0x0303, 16),
    )
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_x509_match_oid_p384_sig",
        setup=_setup_match_oid_p384,
        postcond=_post_match_oid_p384,
    )
)


# ---------------------------------------------------------------------------
# 6. mako_x509_parse_spki
# ---------------------------------------------------------------------------
def _setup_parse_spki(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.regs[3] = _C_BASE
    st.regs[4] = _D_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("spki", _BUF, bv64(_BUF_CAP), False),
            MemRegion("is_p384", _OUT, bv64(8), True),
            MemRegion("pk_rel", _C_BASE, bv64(8), True),
            MemRegion("pk_len", _D_BASE, bv64(8), True),
        ]
    )


def _call_tlv_only(st, target, obligations):
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(
            st, obligations, _BUF, _BUF_CAP, f"tlv_{len(st.path_conds)}"
        )
        return True
    return False


def _post_parse_spki(entry, st):
    ok = st.regs[0] == MAKO_OK
    is_p = load_le(st.mem, entry.regs[2], 8)
    rel = load_le(st.mem, entry.regs[3], 8)
    plen = load_le(st.mem, entry.regs[4], 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            ok,
            z3.And(
                z3.Or(is_p == bv64(0), is_p == bv64(1)),
                z3.UGE(plen, bv64(1)),
                rel + plen == entry.regs[1],
                z3.UGE(rel + plen, rel),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_x509_parse_spki",
        setup=_setup_parse_spki,
        call_handler=_call_tlv_only,
        postcond=_post_parse_spki,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_x509_parse_bc_val
# ---------------------------------------------------------------------------
def _setup_parse_bc(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.regs[3] = _C_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("oct", _BUF, bv64(_BUF_CAP), False),
            MemRegion("flags", _OUT, bv64(8), True),
            MemRegion("plen", _C_BASE, bv64(8), True),
        ]
    )


def _post_parse_bc(entry, st):
    ok = st.regs[0] == MAKO_OK
    fl = load_le(st.mem, entry.regs[2], 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(ok, (fl & bv64(X509_FL_HAS_BC)) != bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_x509_parse_bc_val",
        setup=_setup_parse_bc,
        call_handler=_call_tlv_only,
        postcond=_post_parse_bc,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_x509_parse_ku_val
# ---------------------------------------------------------------------------
def _setup_parse_ku(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("oct", _BUF, bv64(_BUF_CAP), False),
            MemRegion("flags", _OUT, bv64(8), True),
        ]
    )


def _post_parse_ku(entry, st):
    ok = st.regs[0] == MAKO_OK
    fl = load_le(st.mem, entry.regs[2], 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(ok, (fl & bv64(X509_FL_HAS_KU)) != bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_x509_parse_ku_val",
        setup=_setup_parse_ku,
        call_handler=_call_tlv_only,
        postcond=_post_parse_ku,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_x509_parse_ext_entry
# ---------------------------------------------------------------------------
def _call_parse_ext_entry(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"ee_tlv_{idx}")
        return True
    if target == "mako_x509_parse_bc_val":
        obligations.append(
            ("ee_bc_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_5")
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_6")
        fl_ptr, pl_ptr = st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"ee_bc_{idx}")
        rc = z3.BitVec(f"ee_bc_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, fl_ptr, z3.BitVec(f"ee_bc_fl_{idx}", 64), 8)
        st.mem = store_le(st.mem, pl_ptr, z3.BitVec(f"ee_bc_pl_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    if target == "mako_x509_parse_ku_val":
        obligations.append(
            ("ee_ku_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_7")
        fl_ptr = st.regs[2]
        clobber_caller_saved(st, f"ee_ku_{idx}")
        rc = z3.BitVec(f"ee_ku_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, fl_ptr, z3.BitVec(f"ee_ku_fl_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_x509_parse_ext_entry",
        setup=_setup_parse_bc,
        call_handler=_call_parse_ext_entry,
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 10. mako_x509_scan_extensions (bounded loop <= 64)
# ---------------------------------------------------------------------------
def _call_scan_extensions(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"se_tlv_{idx}")
        return True
    if target == "mako_x509_parse_ext_entry":
        obligations.append(
            ("se_ee_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_8")
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_9")
        fl_ptr, pl_ptr = st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"se_ee_{idx}")
        rc = z3.BitVec(f"se_ee_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, fl_ptr, z3.BitVec(f"se_ee_fl_{idx}", 64), 8)
        st.mem = store_le(st.mem, pl_ptr, z3.BitVec(f"se_ee_pl_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    return False


def _inv_scan_extensions(entry, st):
    return z3.And(
        *_frame_inv(
            entry, st, 112, [(16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24)]
        ),
        st.regs[19] == _BUF,
        st.regs[20] == entry.regs[1],
        st.regs[21] == _OUT,
        st.regs[22] == _C_BASE,
        z3.ULE(st.regs[20], bv64(_BUF_CAP)),
        z3.ULE(st.regs[23], st.regs[20]),
        z3.ULE(st.regs[24], bv64(X509_MAX_EXTS)),
    )


register_spec(
    ProofSpec(
        name="mako_x509_scan_extensions",
        setup=_setup_parse_bc,
        call_handler=_call_scan_extensions,
        loops=[
            LoopInvariant(
                label=".Lsext_loop",
                invariant=_inv_scan_extensions,
                variant=lambda e, s: bv64(X509_MAX_EXTS) - s.regs[24],
                havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 23, 24],
                havoc_sp=True,
                havoc_mem=True,
            )
        ],
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 11. mako_x509_parse_validity
# ---------------------------------------------------------------------------
def _call_parse_validity(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"pv_tlv_{idx}")
        return True
    if target == "mako_der_parse_time":
        obligations.append(
            ("pv_tm_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_10")
        out_p = st.regs[2]
        clobber_caller_saved(st, f"pv_tm_{idx}")
        rc = z3.BitVec(f"pv_tm_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, out_p, z3.BitVec(f"pv_tm_v_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_x509_parse_validity",
        setup=_setup_parse_bc,
        call_handler=_call_parse_validity,
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 12. mako_x509_scan_tbs_opt (bounded loop <= 4)
# ---------------------------------------------------------------------------
def _setup_scan_tbs_opt(st):
    st.regs[0] = _BUF
    st.regs[3] = _OUT
    st.regs[4] = _C_BASE
    st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("flags", _OUT, bv64(8), True),
            MemRegion("plen", _C_BASE, bv64(8), True),
        ]
    )


def _call_scan_tbs_opt(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"to_tlv_{idx}")
        return True
    if target == "mako_x509_scan_extensions":
        obligations.append(
            ("to_se_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_11")
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_12")
        fl_ptr, pl_ptr = st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"to_se_{idx}")
        rc = z3.BitVec(f"to_se_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, fl_ptr, z3.BitVec(f"to_se_fl_{idx}", 64), 8)
        st.mem = store_le(st.mem, pl_ptr, z3.BitVec(f"to_se_pl_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    return False


def _inv_scan_tbs_opt(entry, st):
    return z3.And(
        *_frame_inv(
            entry, st, 128, [(16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24)]
        ),
        st.regs[19] == _BUF,
        st.regs[21] == entry.regs[2],
        st.regs[22] == _OUT,
        st.regs[23] == _C_BASE,
        z3.ULE(st.regs[21], bv64(_BUF_CAP)),
        z3.ULE(st.regs[20], st.regs[21]),
        z3.ULE(st.regs[24], bv64(X509_MAX_TBS_OPT)),
    )


register_spec(
    ProofSpec(
        name="mako_x509_scan_tbs_opt",
        setup=_setup_scan_tbs_opt,
        call_handler=_call_scan_tbs_opt,
        loops=[
            LoopInvariant(
                label=".Ltopt_loop",
                invariant=_inv_scan_tbs_opt,
                variant=lambda e, s: bv64(X509_MAX_TBS_OPT) - s.regs[24],
                havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 20, 24],
                havoc_sp=True,
                havoc_mem=True,
            )
        ],
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 13. mako_x509_skip_tbs_head
# ---------------------------------------------------------------------------
def _setup_skip_tbs_head(st):
    st.regs[0] = _BUF
    st.regs[3] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("next_pos", _OUT, bv64(8), True),
        ]
    )


def _post_skip_tbs_head(entry, st):
    ok = st.regs[0] == MAKO_OK
    npos = load_le(st.mem, entry.regs[3], 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(ok, z3.And(z3.UGT(npos, entry.regs[1]), z3.ULE(npos, entry.regs[2]))),
    )


register_spec(
    ProofSpec(
        name="mako_x509_skip_tbs_head",
        setup=_setup_skip_tbs_head,
        call_handler=_call_tlv_only,
        postcond=_post_skip_tbs_head,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 14. mako_x509_parse_tbs & 14b. mako_x509_parse_tbs_spki_opt
# ---------------------------------------------------------------------------
def _setup_parse_tbs(st):
    st.regs[0] = _BUF
    st.regs[3] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("cert", _OUT, bv64(X509_SIZE), True),
        ]
    )


def _call_parse_tbs(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_x509_skip_tbs_head":
        obligations.append(
            ("tbs_sk_rng", _guard(st, z3.ULE(st.regs[1], st.regs[2])))
        )
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_13")
        out_p, end_p, pos_p = st.regs[3], st.regs[2], st.regs[1]
        clobber_caller_saved(st, f"tbs_sk_{idx}")
        rc = z3.BitVec(f"tbs_sk_rc_{idx}", 64)
        npos = z3.BitVec(f"tbs_sk_np_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.path_conds.append(
            z3.Implies(rc == MAKO_OK, z3.And(z3.UGE(npos, pos_p), z3.ULE(npos, end_p)))
        )
        st.mem = store_le(st.mem, out_p, npos, 8)
        st.regs[0] = rc
        return True
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"tbs_tlv_{idx}")
        return True
    if target == "mako_x509_parse_validity":
        obligations.append(
            ("tbs_val_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_14")
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_15")
        nb_p, na_p = st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"tbs_val_{idx}")
        rc = z3.BitVec(f"tbs_val_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, nb_p, z3.BitVec(f"tbs_nb_{idx}", 64), 8)
        st.mem = store_le(st.mem, na_p, z3.BitVec(f"tbs_na_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    if target == "mako_x509_parse_tbs_spki_opt":
        obligations.append(
            ("tbs_so_rng", _guard(st, z3.ULE(st.regs[1], st.regs[2])))
        )
        check_mem_access(st, st.regs[3], X509_SIZE, True, obligations, "cma_16")
        clobber_caller_saved(st, f"tbs_so_{idx}")
        rc = z3.BitVec(f"tbs_so_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.regs[0] = rc
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_x509_parse_tbs",
        setup=_setup_parse_tbs,
        call_handler=_call_parse_tbs,
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


def _call_parse_tbs_spki_opt(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"so_tlv_{idx}")
        return True
    if target == "mako_x509_parse_spki":
        obligations.append(
            ("so_sp_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        check_mem_access(st, st.regs[2], 8, True, obligations, "cma_17")
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_18")
        check_mem_access(st, st.regs[4], 8, True, obligations, "cma_19")
        p_is, p_rel, p_len = st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"so_sp_{idx}")
        rc = z3.BitVec(f"so_sp_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.mem = store_le(st.mem, p_is, z3.BitVec(f"so_sp_is_{idx}", 64), 8)
        st.mem = store_le(st.mem, p_rel, z3.BitVec(f"so_sp_rel_{idx}", 64), 8)
        st.mem = store_le(st.mem, p_len, z3.BitVec(f"so_sp_len_{idx}", 64), 8)
        st.regs[0] = rc
        return True
    if target == "mako_x509_scan_tbs_opt":
        obligations.append(
            ("so_opt_rng", _guard(st, z3.ULE(st.regs[1], st.regs[2])))
        )
        check_mem_access(st, st.regs[3], 8, True, obligations, "cma_20")
        check_mem_access(st, st.regs[4], 8, True, obligations, "cma_21")
        clobber_caller_saved(st, f"so_opt_{idx}")
        rc = z3.BitVec(f"so_opt_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.regs[0] = rc
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_x509_parse_tbs_spki_opt",
        setup=_setup_parse_tbs,
        call_handler=_call_parse_tbs_spki_opt,
        postcond=lambda e, s: z3.Or(
            s.regs[0] == MAKO_OK, s.regs[0] == MAKO_ERR_INVALID
        ),
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_x509_parse_outer_sig
# ---------------------------------------------------------------------------
def _call_parse_outer_sig(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"os_tlv_{idx}")
        return True
    if target == "mako_x509_match_oid_p384_sig":
        obligations.append(
            ("os_oid_buf", _guard(st, _in_buf(_BUF, _BUF_CAP, st.regs[0], st.regs[1])))
        )
        clobber_caller_saved(st, f"os_oid_{idx}")
        m = z3.BitVec(f"os_oid_m_{idx}", 64)
        st.path_conds.append(z3.Or(m == bv64(0), m == bv64(1)))
        st.regs[0] = m
        return True
    return False


def _post_parse_outer_sig(entry, st):
    ok = st.regs[0] == MAKO_OK
    soff = load_le(st.mem, entry.regs[3] + bv64(X509_SIG_OFF), 8)
    slen = load_le(st.mem, entry.regs[3] + bv64(X509_SIG_LEN), 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            ok,
            z3.And(
                z3.UGE(slen, bv64(1)),
                soff + slen == entry.regs[2],
                z3.UGE(soff + slen, soff),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_x509_parse_outer_sig",
        setup=_setup_parse_tbs,
        call_handler=_call_parse_outer_sig,
        postcond=_post_parse_outer_sig,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_x509_parse_der
# ---------------------------------------------------------------------------
def _setup_parse_der(st):
    st.regs[0] = _BUF
    st.regs[2] = _OUT
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("cert", _OUT, bv64(X509_SIZE), True),
        ]
    )


def _call_parse_der(st, target, obligations):
    idx = len(st.path_conds)
    if target == "mako_der_read_tlv":
        _model_der_read_tlv(st, obligations, _BUF, _BUF_CAP, f"pd_tlv_{idx}")
        return True
    if target in ("mako_x509_parse_tbs", "mako_x509_parse_outer_sig"):
        obligations.append(
            (f"pd_{target}_rng", _guard(st, z3.ULE(st.regs[1], st.regs[2])))
        )
        check_mem_access(st, st.regs[3], X509_SIZE, True, obligations, "cma_22")
        clobber_caller_saved(st, f"pd_{target}_{idx}")
        rc = z3.BitVec(f"pd_{target}_rc_{idx}", 64)
        st.path_conds.append(z3.Or(rc == MAKO_OK, rc == MAKO_ERR_INVALID))
        st.regs[0] = rc
        return True
    return False


def _post_parse_der(entry, st):
    return z3.And(
        z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
        load_le(st.mem, entry.regs[2] + bv64(X509_DER_PTR), 8) == entry.regs[0],
        load_le(st.mem, entry.regs[2] + bv64(X509_DER_LEN), 8) == entry.regs[1],
    )


register_spec(
    ProofSpec(
        name="mako_x509_parse_der",
        setup=_setup_parse_der,
        call_handler=_call_parse_der,
        postcond=_post_parse_der,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_x509_path_digest_step
# ---------------------------------------------------------------------------
def _setup_path_digest(st):
    st.regs[0] = _C_BASE
    st.regs[1] = _BUF
    st.regs[4] = _OUT
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_BUF_CAP)))
    st.regions.extend(
        [
            MemRegion("prev", _C_BASE, bv64(32), False),
            MemRegion("der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("out", _OUT, bv64(32), True),
        ]
    )


def _call_path_digest(st, target, obligations):
    if target == "mako_sha256":
        out_p = st.regs[0]
        in_p = st.regs[1]
        in_n = st.regs[2]
        check_mem_access(st, out_p, 32, True, obligations, "cma_23")
        obligations.append(
            (
                f"sha_in_{len(st.path_conds)}",
                _guard(
                    st,
                    z3.Or(
                        _in_buf(_BUF, _BUF_CAP, in_p, in_n),
                        z3.And(in_n == bv64(64), z3.UGE(in_p, st.sp)),
                    ),
                ),
            )
        )
        clobber_caller_saved(st, f"sha_{len(st.path_conds)}")
        for off in range(0, 32, 8):
            st.mem = store_le(
                st.mem,
                out_p + bv64(off),
                z3.BitVec(f"sha_w_{len(st.path_conds)}_{off}", 64),
                8,
            )
        return True
    return False


register_spec(
    ProofSpec(
        name="mako_x509_path_digest_step",
        setup=_setup_path_digest,
        call_handler=_call_path_digest,
        postcond=lambda e, s: s.regs[0] == MAKO_OK,
        stack_limit=256,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_x509_validate_cert_m01 (exact M-01 functional spec)
# ---------------------------------------------------------------------------
def _setup_validate_m01(st):
    st.regs[0] = _OUT
    st.regions.append(MemRegion("cert", _OUT, bv64(X509_SIZE), False))


def _post_validate_m01(entry, st):
    c = entry.regs[0]
    is_leaf = entry.regs[1]
    ts_ms = entry.regs[2]
    fl = load_le(entry.mem, c + bv64(X509_FLAGS), 8)
    pk_len = load_le(entry.mem, c + bv64(X509_PUBKEY_LEN), 8)
    nb = load_le(entry.mem, c + bv64(X509_NOT_BEFORE), 8)
    na = load_le(entry.mem, c + bv64(X509_NOT_AFTER), 8)
    ts_s = z3.UDiv(ts_ms, bv64(1000))
    alg_req = bv64(X509_FL_SIG_P384_SHA384 | X509_FL_SPKI_EC_P384)
    ca_req = bv64(
        X509_FL_HAS_BC | X509_FL_IS_CA | X509_FL_HAS_KU | X509_FL_KU_CERTSIGN
    )
    leaf_ok = z3.And(
        (fl & bv64(X509_FL_IS_CA)) == bv64(0),
        z3.Implies(
            (fl & bv64(X509_FL_HAS_KU)) != bv64(0),
            (fl & bv64(X509_FL_KU_DIGSIG)) != bv64(0),
        ),
    )
    ca_ok = (fl & ca_req) == ca_req
    valid = z3.And(
        (fl & alg_req) == alg_req,
        pk_len == bv64(X509_P384_PUBKEY_LEN),
        z3.UGE(ts_s, nb),
        z3.ULE(ts_s, na),
        z3.If(is_leaf != bv64(0), leaf_ok, ca_ok),
    )
    return st.regs[0] == z3.If(valid, MAKO_OK, MAKO_ERR_CRYPTO)


register_spec(
    ProofSpec(
        name="mako_x509_validate_cert_m01",
        setup=_setup_validate_m01,
        postcond=_post_validate_m01,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_x509_verify_chain_link
# ---------------------------------------------------------------------------
def _setup_verify_chain_link(st):
    st.regs[0] = _OUT
    st.regs[1] = _BUF
    st.regs[2] = _C_BASE
    st.regs[3] = _D_BASE
    st.path_conds.append(
        z3.ULE(load_le(st.mem, _OUT + bv64(X509_DER_LEN), 8), bv64(_BUF_CAP))
    )
    st.path_conds.append(
        z3.ULE(load_le(st.mem, _C_BASE + bv64(X509_DER_LEN), 8), bv64(_BUF_CAP))
    )
    st.regions.extend(
        [
            MemRegion("parent", _OUT, bv64(X509_SIZE), False),
            MemRegion("p_der", _BUF, bv64(_BUF_CAP), False),
            MemRegion("child", _C_BASE, bv64(X509_SIZE), False),
            MemRegion("c_der", _D_BASE, bv64(_BUF_CAP), False),
        ]
    )


def _call_verify_chain_link(st, target, obligations):
    if target == "mako_bytes_eq":
        a, b, n = st.regs[0], st.regs[1], st.regs[2]
        obligations.append(
            (
                f"vcl_a_{len(st.path_conds)}",
                _guard(st, _in_buf(_D_BASE, _BUF_CAP, a, n)),
            )
        )
        obligations.append(
            (
                f"vcl_b_{len(st.path_conds)}",
                _guard(
                    st,
                    z3.Or(
                        _in_buf(_BUF, _BUF_CAP, b, n),
                        _in_buf(_D_BASE, _BUF_CAP, b, n),
                    ),
                ),
            )
        )
        clobber_caller_saved(st, f"vcl_eq_{len(st.path_conds)}")
        eq = z3.BitVec(f"vcl_eq_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return True
    return False


def _post_verify_chain_link(entry, st):
    ok = st.regs[0] == MAKO_OK
    parent = entry.regs[0]
    child = entry.regs[2]
    c_idx = entry.regs[4]
    c_len = entry.regs[5]
    p_fl = load_le(entry.mem, parent + bv64(X509_FLAGS), 8)
    p_plen = load_le(entry.mem, parent + bv64(X509_PATH_LEN_MAX), 8)
    c_ilen = load_le(entry.mem, child + bv64(X509_ISSUER_LEN), 8)
    p_slen = load_le(entry.mem, parent + bv64(X509_SUBJECT_LEN), 8)
    return z3.And(
        z3.Or(ok, st.regs[0] == MAKO_ERR_CRYPTO),
        z3.Implies(
            ok,
            z3.And(
                c_idx != bv64(0),
                z3.ULT(c_idx, c_len),
                c_ilen == p_slen,
                z3.Implies(
                    (p_fl & bv64(X509_FL_HAS_PATHLEN)) != bv64(0),
                    z3.ULE(c_len - bv64(1) - c_idx, p_plen),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_x509_verify_chain_link",
        setup=_setup_verify_chain_link,
        call_handler=_call_verify_chain_link,
        postcond=_post_verify_chain_link,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_nitro_validate_doc_m02 (exact M-02 functional spec)
# ---------------------------------------------------------------------------
def _setup_validate_m02(st):
    st.regs[0] = _OUT
    st.regions.append(MemRegion("doc", _OUT, bv64(NDOC_SIZE), False))


def _post_validate_m02(entry, st):
    d = entry.regs[0]
    mod_len = load_le(entry.mem, d + bv64(0), 8)
    ts_ms = load_le(entry.mem, d + bv64(8), 8)
    dig = load_le(entry.mem, d + bv64(16), 8)
    ca_cnt = load_le(entry.mem, d + bv64(24), 8)
    leaf_len = load_le(entry.mem, d + bv64(32), 8)
    pcr_cnt = load_le(entry.mem, d + bv64(40), 8)
    has_pk = load_le(entry.mem, d + bv64(48), 8)
    pk_len = load_le(entry.mem, d + bv64(56), 8)
    ud_len = load_le(entry.mem, d + bv64(64), 8)
    nc_len = load_le(entry.mem, d + bv64(72), 8)
    all_zero = load_le(entry.mem, d + bv64(80), 8)
    max_pcr = load_le(entry.mem, d + bv64(88), 8)
    min_ca = load_le(entry.mem, d + bv64(96), 8)
    max_ca = load_le(entry.mem, d + bv64(104), 8)

    pre_pcr_ok = z3.And(
        mod_len != bv64(0),
        ts_ms != bv64(0),
        dig == bv64(1),
        ca_cnt != bv64(0),
        z3.ULE(ca_cnt, bv64(NDOC_MAX_CABUNDLE)),
        min_ca != bv64(0),
        z3.ULE(max_ca, bv64(NDOC_MAX_CERT_LEN)),
        z3.ULE(min_ca, max_ca),
        leaf_len != bv64(0),
        z3.ULE(leaf_len, bv64(NDOC_MAX_CERT_LEN)),
        pcr_cnt != bv64(0),
        z3.ULE(pcr_cnt, bv64(NDOC_MAX_PCRS)),
        z3.ULE(max_pcr, bv64(NDOC_MAX_PCR_IDX)),
    )
    post_pcr_ok = z3.And(
        z3.Implies(
            has_pk != bv64(0),
            z3.And(pk_len != bv64(0), z3.ULE(pk_len, bv64(NDOC_MAX_PUBKEY_LEN))),
        ),
        z3.ULE(ud_len, bv64(NDOC_MAX_USER_DATA)),
        z3.ULE(nc_len, bv64(NDOC_MAX_NONCE)),
    )
    exp = z3.If(
        z3.Not(pre_pcr_ok),
        MAKO_ERR_INVALID,
        z3.If(
            all_zero != bv64(0),
            MAKO_ERR_CRYPTO,
            z3.If(post_pcr_ok, MAKO_OK, MAKO_ERR_INVALID),
        ),
    )
    return st.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_nitro_validate_doc_m02",
        setup=_setup_validate_m02,
        postcond=_post_validate_m02,
    )
)
