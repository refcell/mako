"""Formal Z3 specifications for src/utilities/io/wal.S (12 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_UNDERFLOW = (1 << 64) - 3
_ERR_BOUNDS = (1 << 64) - 4
_ERR_IO = (1 << 64) - 12
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14
_ERR_CRYPTO = (1 << 64) - 15

_WAL_HDR_SIZE = 24
_WAL_RH_SIZE = 48
_WAL_STATE_SIZE = 64
_WAL_MAX_PAYLOAD = 65536
_WAL_MAX_LOG_BYTES = 1 << 30
_WAL_IO_MAX_RETRIES = 64
_WAL_MAX_RECOVER_RECS = 1048576

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000
_B4 = 0x5000_0000
_B5 = 0x6000_0000


def _call_stub(st, target, obs):
    if target in ("mako_wal_crc32c_byte", "mako_wal_crc32c_update", "mako_wal_compute_crc"):
        clobber_caller_saved(st, f"wcrc_{len(obs)}")
        r = z3.BitVec(f"wcrc_r_{len(obs)}", 64)
        st.path_conds.append(z3.ULE(r, bv64(0xFFFFFFFF)))
        st.regs[0] = r
        return True
    if target == "mako_wal_hdr_encode":
        clobber_caller_saved(st, f"whe_{len(obs)}")
        r = z3.BitVec(f"whe_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_INVALID)))
        st.regs[0] = r
        return True
    if target == "mako_wal_hdr_decode":
        outp = st.regs[1]
        clobber_caller_saved(st, f"whd_{len(obs)}")
        r = z3.BitVec(f"whd_r_{len(obs)}", 64)
        flags = z3.BitVec(f"whd_f_{len(obs)}", 64)
        seq = z3.BitVec(f"whd_s_{len(obs)}", 64)
        plen = z3.BitVec(f"whd_l_{len(obs)}", 64)
        crc = z3.BitVec(f"whd_c_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.UGE(flags, bv64(1)),
                    z3.ULE(flags, bv64(3)),
                    z3.ULE(plen, bv64(_WAL_MAX_PAYLOAD)),
                    z3.ULE(crc, bv64(0xFFFFFFFF)),
                ),
                r == bv64(_ERR_INVALID),
            )
        )
        st.mem = store_le(st.mem, outp, bv64(0x4C41574D), 8)
        st.mem = store_le(st.mem, outp + bv64(8), flags, 8)
        st.mem = store_le(st.mem, outp + bv64(16), seq, 8)
        st.mem = store_le(st.mem, outp + bv64(24), plen, 8)
        st.mem = store_le(st.mem, outp + bv64(32), crc, 8)
        st.mem = store_le(st.mem, outp + bv64(40), bv64(0), 8)
        st.regs[0] = r
        return True
    if target == "mako_bufio_copy":
        clobber_caller_saved(st, f"bcp_{len(obs)}")
        return True
    if target == "mako_io_disk_write":
        req_len = st.regs[3]
        clobber_caller_saved(st, f"idw_{len(obs)}")
        r = z3.BitVec(f"idw_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(r, req_len), r == bv64(_ERR_IO))
        )
        st.regs[0] = r
        return True
    if target == "mako_io_disk_read":
        req_len = st.regs[3]
        clobber_caller_saved(st, f"idr_{len(obs)}")
        r = z3.BitVec(f"idr_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(r, req_len), r == bv64(_ERR_IO))
        )
        st.regs[0] = r
        return True
    if target == "mako_wal_disk_write_all":
        clobber_caller_saved(st, f"wdwa_{len(obs)}")
        r = z3.BitVec(f"wdwa_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_IO)))
        st.regs[0] = r
        return True
    if target == "mako_wal_disk_read_exact":
        req_len = st.regs[3]
        clobber_caller_saved(st, f"wdre_{len(obs)}")
        r = z3.BitVec(f"wdre_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, req_len), r == bv64(_ERR_IO)))
        st.regs[0] = r
        return True
    if target == "mako_wal_read_payload_and_crc":
        clobber_caller_saved(st, f"wrpc_{len(obs)}")
        r = z3.BitVec(f"wrpc_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                r == bv64(_OK),
                r == bv64(_ERR_IO),
                r == bv64(_ERR_UNDERFLOW),
                r == bv64(_ERR_CRYPTO),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_wal_commit_rec":
        clobber_caller_saved(st, f"wcr_{len(obs)}")
        return True
    if target == "mako_wal_read_header":
        hdrp, pcap = st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"wrh_{len(obs)}")
        r = z3.BitVec(f"wrh_r_{len(obs)}", 64)
        plen = z3.BitVec(f"wrh_l_{len(obs)}", 64)
        crc = z3.BitVec(f"wrh_c_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.ULE(plen, pcap),
                    z3.ULE(plen, bv64(_WAL_MAX_PAYLOAD)),
                    z3.ULE(crc, bv64(0xFFFFFFFF)),
                ),
                r == bv64(_ERR_NOT_FOUND),
                r == bv64(_ERR_UNDERFLOW),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_OVERFLOW),
                r == bv64(_ERR_BOUNDS),
                r == bv64(_ERR_IO),
            )
        )
        st.mem = store_le(st.mem, hdrp + bv64(24), plen, 8)
        st.mem = store_le(st.mem, hdrp + bv64(32), crc, 8)
        st.regs[0] = r
        return True
    if target == "mako_wal_read_next":
        clobber_caller_saved(st, f"wrn_{len(obs)}")
        r = z3.BitVec(f"wrn_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                r == bv64(_OK),
                r == bv64(_ERR_NOT_FOUND),
                r == bv64(_ERR_UNDERFLOW),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_OVERFLOW),
                r == bv64(_ERR_CRYPTO),
                r == bv64(_ERR_BOUNDS),
                r == bv64(_ERR_IO),
            )
        )
        st.regs[0] = r
        return True
    return False


# 1. mako_wal_crc32c_byte(crc_state, byte)
register_spec(
    ProofSpec(
        name="mako_wal_crc32c_byte",
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        loops=(
            LoopInvariant(
                label=".Lwcrcb_loop",
                invariant=lambda e, st: z3.And(
                    z3.ULE(st.regs[0], bv64(0xFFFFFFFF)),
                    st.regs[2] == bv64(0x82F63B78),
                    z3.ULE(st.regs[3], bv64(8)),
                ),
                variant=lambda e, st: bv64(8) - st.regs[3],
            ),
        ),
    )
)


# 2. mako_wal_crc32c_update(crc_state, buf, len)
register_spec(
    ProofSpec(
        name="mako_wal_crc32c_update",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[2], False)),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_B0),
            z3.ULE(st.regs[2], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        loops=(
            LoopInvariant(
                label=".Lwcrcu_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    z3.ULE(st.regs[19], bv64(0xFFFFFFFF)),
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[2]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                ),
                variant=lambda e, st: e.regs[2] - st.regs[22],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 3. mako_wal_crc32c(buf, len)
register_spec(
    ProofSpec(
        name="mako_wal_crc32c",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_WAL_MAX_PAYLOAD))
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        call_handler=_call_stub,
    )
)


# 4. mako_wal_compute_crc(hdr20, payload, len)
register_spec(
    ProofSpec(
        name="mako_wal_compute_crc",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr20", bv64(_B0), bv64(20), False)),
            st.regions.append(MemRegion("payload", bv64(_B1), st.regs[2], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        call_handler=_call_stub,
    )
)


# 5. mako_wal_hdr_encode(flags, seq, payload, len, hdr_out)
register_spec(
    ProofSpec(
        name="mako_wal_hdr_encode",
        setup=lambda st: (
            st.regions.append(MemRegion("payload", bv64(_B0), st.regs[3], False)),
            st.regions.append(MemRegion("hdr_out", bv64(_B1), bv64(_WAL_HDR_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[2] == bv64(_B0),
            st.regs[4] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD + 16)),
        ),
        postcond=lambda e, r: z3.If(
            z3.And(
                z3.UGE(e.regs[0], bv64(1)),
                z3.ULE(e.regs[0], bv64(3)),
                z3.ULE(e.regs[3], bv64(_WAL_MAX_PAYLOAD)),
            ),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[4], 4) == z3.BitVecVal(0x4C41574D, 32),
                load_le(r.mem, e.regs[4] + bv64(8), 8) == e.regs[1],
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 6. mako_wal_hdr_decode(hdr_buf, out)
register_spec(
    ProofSpec(
        name="mako_wal_hdr_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr_buf", bv64(_B0), bv64(_WAL_HDR_SIZE), False)),
            st.regions.append(MemRegion("out", bv64(_B1), bv64(_WAL_RH_SIZE), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    load_le(r.mem, e.regs[1], 8) == bv64(0x4C41574D),
                    z3.UGE(load_le(r.mem, e.regs[1] + bv64(8), 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[1] + bv64(8), 8), bv64(3)),
                    z3.ULE(load_le(r.mem, e.regs[1] + bv64(24), 8), bv64(_WAL_MAX_PAYLOAD)),
                ),
            ),
        ),
    )
)


# 7. mako_wal_encode_record(flags, seq, payload, len, dst, cap)
register_spec(
    ProofSpec(
        name="mako_wal_encode_record",
        setup=lambda st: (
            st.regions.append(MemRegion("payload", bv64(_B0), st.regs[3], False)),
            st.regions.append(MemRegion("dst", bv64(_B1), st.regs[5], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[2] == bv64(_B0),
            st.regs[4] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD + 16)),
            z3.ULE(st.regs[5], bv64(_WAL_MAX_PAYLOAD + 64)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(
                r.regs[0] == e.regs[3] + bv64(_WAL_HDR_SIZE),
                z3.ULE(r.regs[0], e.regs[5]),
            ),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        call_handler=_call_stub,
    )
)


# 8. mako_wal_verify_record(buf, avail, expected_seq, out, rec_size_out)
register_spec(
    ProofSpec(
        name="mako_wal_verify_record",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("out", bv64(_B1), bv64(_WAL_RH_SIZE), True)),
            st.regions.append(MemRegion("rso", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            st.regs[4] == bv64(_B2),
            z3.ULE(st.regs[1], bv64(_WAL_MAX_PAYLOAD + 64)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_OVERFLOW),
                r.regs[0] == bv64(_ERR_CRYPTO),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[4], 8), bv64(_WAL_HDR_SIZE)),
                    z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
                    load_le(r.mem, e.regs[3] + bv64(16), 8) == e.regs[2],
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 9. mako_wal_init(st, vt, max_bytes, start_seq)
register_spec(
    ProofSpec(
        name="mako_wal_init",
        setup=lambda st: st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.If(
            z3.And(
                z3.UGE(e.regs[2], bv64(_WAL_HDR_SIZE)),
                z3.ULE(e.regs[2], bv64(_WAL_MAX_LOG_BYTES)),
            ),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[0], 8) == e.regs[1],
                load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
                load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
                load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[2],
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
    )
)


# 10. mako_wal_disk_write_all(vt, off, buf, len)
register_spec(
    ProofSpec(
        name="mako_wal_disk_write_all",
        setup=lambda st: (
            st.regions.append(MemRegion("vt", bv64(_B0), bv64(64), False)),
            st.regions.append(MemRegion("buf", bv64(_B1), st.regs[3], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_WAL_MAX_LOG_BYTES)),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_IO)),
        loops=(
            LoopInvariant(
                label=".Lwdw_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    z3.ULE(st.regs[22], e.regs[3]),
                    z3.ULE(st.regs[23], bv64(_WAL_IO_MAX_RETRIES)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: bv64(_WAL_IO_MAX_RETRIES) - st.regs[23],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 11. mako_wal_disk_read_exact(vt, off, buf, len)
register_spec(
    ProofSpec(
        name="mako_wal_disk_read_exact",
        setup=lambda st: (
            st.regions.append(MemRegion("vt", bv64(_B0), bv64(64), False)),
            st.regions.append(MemRegion("buf", bv64(_B1), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_WAL_MAX_LOG_BYTES)),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[3]), r.regs[0] == bv64(_ERR_IO)
        ),
        loops=(
            LoopInvariant(
                label=".Lwdr_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(st.regs[23], e.regs[3]),
                    z3.ULE(st.regs[24], bv64(_WAL_IO_MAX_RETRIES)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: bv64(_WAL_IO_MAX_RETRIES) - st.regs[24],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 12. mako_wal_append(st, flags, payload, len)
register_spec(
    ProofSpec(
        name="mako_wal_append",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
            st.regions.append(MemRegion("payload", bv64(_B1), st.regs[3], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD + 16)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == load_le(e.mem, e.regs[0] + bv64(16), 8),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_FULL),
            r.regs[0] == bv64(_ERR_IO),
        ),
        call_handler=_call_stub,
    )
)


# 13. mako_wal_read_payload_and_crc(vt, payload_off, hdr24, payload_buf, payload_len, expected_crc)
register_spec(
    ProofSpec(
        name="mako_wal_read_payload_and_crc",
        setup=lambda st: (
            st.regions.append(MemRegion("vt", bv64(_B0), bv64(64), False)),
            st.regions.append(MemRegion("hdr24", bv64(_B1), bv64(_WAL_HDR_SIZE), False)),
            st.regions.append(MemRegion("pbuf", bv64(_B2), st.regs[4], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[4], bv64(_WAL_MAX_PAYLOAD)),
            z3.ULE(st.regs[5], bv64(0xFFFFFFFF)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
            r.regs[0] == bv64(_ERR_CRYPTO),
        ),
        call_handler=_call_stub,
    )
)


# 13b. mako_wal_commit_rec(st, off, src, dst)
register_spec(
    ProofSpec(
        name="mako_wal_commit_rec",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
            st.regions.append(MemRegion("src", bv64(_B1), bv64(_WAL_RH_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_B2), bv64(_WAL_RH_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
        ),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0] + bv64(8), 8)
            == e.regs[1] + bv64(_WAL_HDR_SIZE) + load_le(e.mem, e.regs[2] + bv64(24), 8),
            load_le(r.mem, e.regs[0] + bv64(56), 8) == load_le(r.mem, e.regs[0] + bv64(8), 8),
            load_le(r.mem, e.regs[0] + bv64(16), 8)
            == load_le(e.mem, e.regs[2] + bv64(16), 8) + bv64(1),
            load_le(r.mem, e.regs[3] + bv64(16), 8) == load_le(e.mem, e.regs[2] + bv64(16), 8),
        ),
    )
)



# 13c. mako_wal_read_header(st, raw24, hdr, payload_cap)
register_spec(
    ProofSpec(
        name="mako_wal_read_header",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
            st.regions.append(MemRegion("raw24", bv64(_B1), bv64(_WAL_HDR_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B2), bv64(_WAL_RH_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            z3.ULE(st.regs[3], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_IO),
        ),
        call_handler=_call_stub,
    )
)



# 14. mako_wal_read_next(st, payload_buf, payload_cap, hdr_out)
register_spec(
    ProofSpec(
        name="mako_wal_read_next",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
            st.regions.append(MemRegion("pbuf", bv64(_B1), st.regs[2], True)),
            st.regions.append(MemRegion("hout", bv64(_B2), bv64(_WAL_RH_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_CRYPTO),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_IO),
        ),
        call_handler=_call_stub,
    )
)


# 15. mako_wal_recover(st, scratch, scratch_cap, max_records)
register_spec(
    ProofSpec(
        name="mako_wal_recover",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_WAL_STATE_SIZE), True)),
            st.regions.append(MemRegion("scratch", bv64(_B1), st.regs[2], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_WAL_MAX_PAYLOAD)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[3]),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        loops=(
            LoopInvariant(
                label=".Lwrec_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(112),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(e.regs[3], bv64(_WAL_MAX_RECOVER_RECS)),
                    z3.ULE(st.regs[23], e.regs[3]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: e.regs[3] - st.regs[23],
            ),
        ),
        call_handler=_call_stub,
    )
)
