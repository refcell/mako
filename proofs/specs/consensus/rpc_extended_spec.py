"""100% formal machine-code proofs for src/consensus/rpc/extended.S (23 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_JW_SIZE = 24
_JW_LEN = 16
_RPC_REQ_SIZE = 64
_RPC_REQ_MOFF = 0
_RPC_REQ_MLEN = 8
_RPC_REQ_POFF = 16
_RPC_REQ_PLEN = 24
_RPC_REQ_IOFF = 32
_RPC_REQ_ILEN = 40
_RPC_REQ_FLAGS = 48

_OPRPC_CTX_SIZE = 80
_OPRPC_CTX_CFG = 24
_OPRPC_CTX_SEQ = 40
_OPRPC_CTX_ADMIN_EN = 72

_OPRPC_EXT_SIZE = 64
_OPRPC_EXT_BASE = 0
_OPRPC_EXT_PEERS = 8
_OPRPC_EXT_GATER = 16
_OPRPC_EXT_SELF_ID = 24
_OPRPC_EXT_COND_EN = 32
_OPRPC_EXT_LEADER_OVRD = 40
_OPRPC_EXT_P2P_EN = 48
_OPRPC_EXT_NODE = 56

_RCFG_SIZE = 320
_SEQ_SIZE = 256
_SEQ_RECOVERY_MODE = 208

_PT_COUNT = 0
_PT_ENTRIES = 16
_PEER_ENTRY_SIZE = 48
_PEER_CAP = 32
_PT_SIZE = 1552

_GATER_BLK_PEER_CNT = 0
_GATER_BLK_PEERS = 32
_GATER_CAP = 32
_GATER_SIZE = 2848

_CNODE_SIZE = 38576
_CNODE_PEERS = 1616
_CNODE_RPC_CTX = 704
_CNODE_ADMIN_EN = 24

_ERR_INV = -1
_ERR_BND = -4
_ERR_NF = -13
_RPC_PARSE = -32700
_RPC_INVREQ = -32600
_RPC_NOMETH = -32601
_RPC_INVPAR = -32602
_RPC_SRV = -32000

_EXT_STR_SYMS: Tuple[Tuple[str, int], ...] = (
    ("mako_ext_m_healthz", 7),
    ("mako_ext_m_cond_en", 22),
    ("mako_ext_m_rec_mode", 17),
    ("mako_ext_m_set_rec", 20),
    ("mako_ext_m_ovrd_ldr", 20),
    ("mako_ext_m_p2p_self", 10),
    ("mako_ext_m_p2p_peers", 11),
    ("mako_ext_m_p2p_stats", 15),
    ("mako_ext_m_p2p_blk", 15),
    ("mako_ext_m_p2p_unblk", 17),
    ("mako_ext_m_p2p_lst", 22),
    ("mako_ext_m_p2p_prot", 17),
    ("mako_ext_m_p2p_unprot", 19),
    ("mako_ext_j_true", 4),
    ("mako_ext_j_false", 5),
    ("mako_ext_j_null", 4),
    ("mako_ext_j_healthz", 24),
    ("mako_ext_j_sc0", 19),
    ("mako_ext_j_sc1", 51),
    ("mako_ext_j_sc2", 25),
    ("mako_ext_j_sc3", 28),
    ("mako_ext_j_sc4", 119),
    ("mako_ext_j_pi0", 10),
    ("mako_ext_j_pi1", 10),
    ("mako_ext_j_pi2", 120),
    ("mako_ext_j_pi3", 11),
    ("mako_ext_j_pi4", 42),
    ("mako_ext_j_ps0", 13),
    ("mako_ext_j_ps1", 9),
    ("mako_ext_j_ps2", 15),
    ("mako_ext_j_ps3", 17),
    ("mako_ext_j_ps4", 17),
    ("mako_ext_j_ps5", 17),
    ("mako_ext_j_ps6", 10),
    ("mako_ext_j_ps7", 9),
    ("mako_ext_j_ps8", 19),
    ("mako_ext_j_pd0", 18),
    ("mako_ext_j_pd1", 10),
    ("mako_ext_j_pd2", 16),
    ("mako_ext_j_pd3", 35),
)

_STR_BASE = 0x60000000
_STR_LEN = 0x2000


def _pin_stack(st: SymState) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _attach_ext_strs(st: SymState) -> None:
    st.regions.append(MemRegion("ext_strs", bv64(_STR_BASE), bv64(_STR_LEN), writable=False))
    off = 0
    for name, sz in _EXT_STR_SYMS:
        st.sym_addrs[name] = bv64(_STR_BASE + off)
        off += (sz + 15) & ~15


def _check_slice(
    st: SymState, ptr: z3.BitVecRef, n: z3.BitVecRef, writable: bool
) -> z3.BoolRef:
    lo = st.stack_top - bv64(st.stack_limit)
    in_stack = z3.And(z3.UGE(ptr, lo), z3.ULE(ptr, ptr + n), z3.ULE(ptr + n, st.stack_top))
    opts = [in_stack]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        opts.append(
            z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(ptr, ptr + n),
                z3.ULE(ptr + n, reg.base + reg.length),
            )
        )
    return z3.Or(n == bv64(0), *opts)


def _check_in_reg_or_stack(st: SymState, ptr: z3.BitVecRef, sz: int, write: bool) -> z3.BoolRef:
    return _check_slice(st, ptr, bv64(sz), write)


def _ext_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_slice(st, buf, cap, True),
        )
        obligations.append((f"jwi_0x{st.pc:x}", z3.Implies(pcond, ok)))
        st.mem = store_le(st.mem, w, buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(_JW_LEN), bv64(0), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(0)
        return

    if target in ("mako_json_w_byte", "mako_json_w_u64", "mako_oprpc_write_i64",
                  "mako_oprpc_write_bool"):
        w = st.regs[0]
        ok = _check_in_reg_or_stack(st, w, _JW_SIZE, True)
        obligations.append((f"jw1_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"jw1_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target in ("mako_json_w_raw", "mako_oprpc_write_pfx_u64"):
        w, src, n = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_slice(st, src, n, False),
        )
        obligations.append((f"jwr_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"jwr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target == "mako_hex_encode_u64":
        dst = st.regs[1]
        ok = _check_in_reg_or_stack(st, dst, 16, True)
        obligations.append((f"hex_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(16)
        return

    if target == "mako_hex_decode":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, dst, 16, True),
            _check_slice(st, src, n, False),
        )
        obligations.append((f"hdec_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"hdec_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(16), res == bv64(_ERR_INV)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_write_peer16":
        w, peer = st.regs[0], st.regs[1]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_in_reg_or_stack(st, peer, 16, False),
        )
        obligations.append((f"wp16_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wp16_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_write_peer_scores":
        w = st.regs[0]
        ok = _check_in_reg_or_stack(st, w, _JW_SIZE, True)
        obligations.append((f"wsc_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wsc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_write_peer_info":
        w, peer = st.regs[0], st.regs[1]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_in_reg_or_stack(st, peer, 16, False),
        )
        obligations.append((f"wpi_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wpi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_write_blocked_list":
        w, gater = st.regs[0], st.regs[1]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, False),
        )
        obligations.append((f"wbl_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wbl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND), res == bv64(_ERR_INV)))
        st.regs[0] = res
        return

    if target in ("mako_oprpc_write_peer_stats", "mako_oprpc_write_peer_dump"):
        w, pt, gater = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_in_reg_or_stack(st, pt, _PT_SIZE, False),
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, False),
        )
        obligations.append((f"wpd_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wpd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND), res == bv64(_ERR_INV)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_write_peer_dump_entry":
        w, ent, gater = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_in_reg_or_stack(st, ent, _PEER_ENTRY_SIZE, False),
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, False),
        )
        obligations.append((f"wde_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"wde_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_count_active_peers":
        pt = st.regs[0]
        ok = _check_in_reg_or_stack(st, pt, _PT_SIZE, False)
        obligations.append((f"cap_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"cap_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(_PEER_CAP)), res == bv64(_ERR_INV)))
        st.regs[0] = res
        return

    if target == "mako_gater_is_peer_protected":
        gater, peer = st.regs[0], st.regs[1]
        ok = z3.And(
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, False),
            _check_in_reg_or_stack(st, peer, 16, False),
        )
        obligations.append((f"gip_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"gip_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return

    if target in ("mako_gater_block_peer", "mako_gater_unblock_peer",
                  "mako_gater_protect_peer", "mako_gater_unprotect_peer"):
        gater, peer = st.regs[0], st.regs[1]
        ok = z3.And(
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, True),
            _check_in_reg_or_stack(st, peer, 16, False),
        )
        obligations.append((f"gmut_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"gmut_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_ERR_INV), res == bv64(-5)))
        st.regs[0] = res
        return

    if target == "mako_oprpc_extract_first_param":
        buf, poff, plen, blen, eo_p, el_p = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            z3.ULE(poff, blen),
            z3.ULE(plen, blen - poff),
            _check_in_reg_or_stack(st, eo_p, 8, True),
            _check_in_reg_or_stack(st, el_p, 8, True),
        )
        obligations.append((f"efp_0x{st.pc:x}", z3.Implies(pcond, ok)))
        eo = z3.BitVec(f"efp_eo_{st.steps}", 64)
        el = z3.BitVec(f"efp_el_{st.steps}", 64)
        res = z3.BitVec(f"efp_r_{st.steps}", 64)
        st.mem = store_le(st.mem, eo_p, eo, 8)
        st.mem = store_le(st.mem, el_p, el, 8)
        st.path_conds.append(
            z3.Or(
                z3.And(res == bv64(0), z3.ULE(eo, blen), z3.ULE(el, blen - eo)),
                res == bv64(_RPC_INVPAR),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_oprpc_bytes_eq":
        a, b, n = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(_check_slice(st, a, n, False), _check_slice(st, b, n, False))
        obligations.append((f"beq_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"beq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return

    if target == "mako_json_peek_byte":
        buf, pos, n = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(_check_slice(st, buf, n, False), z3.ULE(pos, n))
        obligations.append((f"pk_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        ch = z3.BitVec(f"pk_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.ULT(pos, n), z3.ULE(ch, bv64(255))), z3.And(pos == n, ch == bv64(-1)))
        )
        st.regs[0] = ch
        return

    if target == "mako_oprpc_parse_bool_param":
        buf, poff, plen, blen, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            z3.ULE(poff, blen),
            z3.ULE(plen, blen - poff),
            _check_in_reg_or_stack(st, out_p, 8, True),
        )
        obligations.append((f"pbool_0x{st.pc:x}", z3.Implies(pcond, ok)))
        val = z3.BitVec(f"pbool_v_{st.steps}", 64)
        res = z3.BitVec(f"pbool_r_{st.steps}", 64)
        st.mem = store_le(st.mem, out_p, val, 8)
        st.path_conds.append(
            z3.Or(
                z3.And(res == bv64(0), z3.Or(val == bv64(0), val == bv64(1))),
                res == bv64(_RPC_INVPAR),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_oprpc_parse_peer16_param":
        buf, poff, plen, blen, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            z3.ULE(poff, blen),
            z3.ULE(plen, blen - poff),
            _check_in_reg_or_stack(st, out_p, 16, True),
        )
        obligations.append((f"pp16_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"pp16_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(_RPC_INVPAR)))
        st.regs[0] = res
        return

    if target in ("mako_oprpc_route_method", "mako_oprpc_route_ext_admin",
                  "mako_oprpc_route_opp2p", "mako_oprpc_route_method_ext"):
        name, n = st.regs[0], st.regs[1]
        ok = _check_slice(st, name, n, False)
        obligations.append((f"rt_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"rt_r_{st.steps}", 64)
        bounds = {
            "mako_oprpc_route_method": (1, 7),
            "mako_oprpc_route_ext_admin": (8, 12),
            "mako_oprpc_route_opp2p": (13, 20),
            "mako_oprpc_route_method_ext": (1, 20),
        }[target]
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(res, bv64(bounds[0])), z3.ULE(res, bv64(bounds[1]))),
                res == bv64(_ERR_NF),
            )
        )
        st.regs[0] = res
        return

    if target in ("mako_oprpc_exec_optimism", "mako_oprpc_exec_admin"):
        buf, blen, req, ctx, rw = st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            _check_in_reg_or_stack(st, req, _RPC_REQ_SIZE, False),
            _check_in_reg_or_stack(st, ctx, _OPRPC_CTX_SIZE, True),
            _check_in_reg_or_stack(st, rw, _JW_SIZE, True),
        )
        obligations.append((f"exb_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"exb_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                res == bv64(0), res == bv64(_ERR_BND),
                res == bv64(_RPC_NOMETH), res == bv64(_RPC_INVPAR), res == bv64(_RPC_SRV),
            )
        )
        st.regs[0] = res
        return

    if target == "mako_oprpc_exec_opp2p_mutate":
        buf, blen, req, gater, rw = st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            _check_in_reg_or_stack(st, req, _RPC_REQ_SIZE, False),
            _check_in_reg_or_stack(st, gater, _GATER_SIZE, True),
            _check_in_reg_or_stack(st, rw, _JW_SIZE, True),
        )
        obligations.append((f"exm_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"exm_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                res == bv64(0), res == bv64(_ERR_BND),
                res == bv64(_RPC_NOMETH), res == bv64(_RPC_INVPAR), res == bv64(_RPC_SRV),
            )
        )
        st.regs[0] = res
        return

    if target in ("mako_oprpc_exec_ext_admin", "mako_oprpc_exec_opp2p", "mako_oprpc_dispatch_ext"):
        buf, blen, req, ext, rw = st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        ok = z3.And(
            _check_slice(st, buf, blen, False),
            _check_in_reg_or_stack(st, req, _RPC_REQ_SIZE, False),
            _check_in_reg_or_stack(st, ext, _OPRPC_EXT_SIZE, True),
            _check_in_reg_or_stack(st, rw, _JW_SIZE, True),
        )
        obligations.append((f"exe_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"exe_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                res == bv64(0), res == bv64(_ERR_BND),
                res == bv64(_RPC_NOMETH), res == bv64(_RPC_INVPAR), res == bv64(_RPC_SRV),
            )
        )
        st.regs[0] = res
        return

    if target == "mako_rpc_is_batch":
        buf, n = st.regs[0], st.regs[1]
        ok = _check_slice(st, buf, n, False)
        obligations.append((f"isb_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"isb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == bv64(_RPC_PARSE)))
        st.regs[0] = res
        return

    if target == "mako_rpc_parse_req":
        buf, pos, n, req_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        ok = z3.And(
            _check_slice(st, buf, n, False),
            z3.ULE(pos, n),
            _check_in_reg_or_stack(st, req_p, _RPC_REQ_SIZE, True),
        )
        obligations.append((f"prq_0x{st.pc:x}", z3.Implies(pcond, ok)))
        mo = z3.BitVec(f"prq_mo_{st.steps}", 64)
        ml = z3.BitVec(f"prq_ml_{st.steps}", 64)
        po = z3.BitVec(f"prq_po_{st.steps}", 64)
        pl = z3.BitVec(f"prq_pl_{st.steps}", 64)
        io = z3.BitVec(f"prq_io_{st.steps}", 64)
        il = z3.BitVec(f"prq_il_{st.steps}", 64)
        fl = z3.BitVec(f"prq_fl_{st.steps}", 64)
        res = z3.BitVec(f"prq_r_{st.steps}", 64)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_MOFF), mo, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_MLEN), ml, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_POFF), po, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_PLEN), pl, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_IOFF), io, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_ILEN), il, 8)
        st.mem = store_le(st.mem, req_p + bv64(_RPC_REQ_FLAGS), fl, 8)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    res == bv64(0),
                    z3.ULE(mo, n), z3.ULE(ml, n - mo),
                    z3.ULE(po, n), z3.ULE(pl, n - po),
                    z3.ULE(io, n), z3.ULE(il, n - io),
                ),
                res == bv64(_RPC_PARSE),
                res == bv64(_RPC_INVREQ),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_rpc_write_result":
        w, idp, idl, rp, rl = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_slice(st, idp, idl, False),
            _check_slice(st, rp, rl, False),
        )
        obligations.append((f"wres_0x{st.pc:x}", z3.Implies(pcond, ok)))
        wlen = z3.BitVec(f"wres_len_{st.steps}", 64)
        res = z3.BitVec(f"wres_r_{st.steps}", 64)
        st.mem = store_le(st.mem, w + bv64(_JW_LEN), wlen, 8)
        st.path_conds.append(
            z3.Or(
                z3.And(res == bv64(0), z3.ULE(wlen, bv64(1 << 30))),
                res == bv64(_ERR_BND),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_rpc_write_error":
        w, idp, idl = st.regs[0], st.regs[1], st.regs[2]
        ok = z3.And(
            _check_in_reg_or_stack(st, w, _JW_SIZE, True),
            _check_slice(st, idp, idl, False),
        )
        obligations.append((f"werr_0x{st.pc:x}", z3.Implies(pcond, ok)))
        wlen = z3.BitVec(f"werr_len_{st.steps}", 64)
        res = z3.BitVec(f"werr_r_{st.steps}", 64)
        st.mem = store_le(st.mem, w + bv64(_JW_LEN), wlen, 8)
        st.path_conds.append(
            z3.Or(
                z3.And(res == bv64(0), z3.ULE(wlen, bv64(1 << 30))),
                res == bv64(_ERR_BND),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_oprpc_handle_request_ext":
        ext, rb, rl, ob, oc, sb, sc = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6],
        )
        ok = z3.And(
            _check_in_reg_or_stack(st, ext, _OPRPC_EXT_SIZE, True),
            _check_slice(st, rb, rl, False),
            _check_slice(st, ob, oc, True),
            _check_slice(st, sb, sc, True),
        )
        obligations.append((f"hre_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, tag)
        res = z3.BitVec(f"hre_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, oc), res == bv64(_ERR_BND)))
        st.regs[0] = res
        return

    raise AssertionError(f"Unhandled call target in rpc_extended_spec: {target}")


# ---------------------------------------------------------------------------
# 1..5: JSON primitive writers & param parsers
# ---------------------------------------------------------------------------


def _setup_writer_only(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)


def _post_ok_or_bnd(_e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_ERR_BND))


register_spec(ProofSpec(
    name="mako_oprpc_write_i64",
    setup=_setup_writer_only,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_write_bool",
    setup=_setup_writer_only,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))


def _setup_write_peer16(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("peer", bv64(0x20000000), bv64(16), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)


register_spec(ProofSpec(
    name="mako_oprpc_write_peer16",
    setup=_setup_write_peer16,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))


def _setup_parse_bool(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("buf", bv64(0x10000000), bv64(4096), writable=False))
    st.regions.append(MemRegion("out", bv64(0x20000000), bv64(8), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[4] = bv64(0x20000000)
    poff, plen, blen = st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    st.path_conds.append(z3.ULE(poff, blen))
    st.path_conds.append(z3.ULE(plen, blen - poff))


def _post_parse_bool(_e: SymState, st: SymState) -> z3.BoolRef:
    v = load_le(st.mem, bv64(0x20000000), 8)
    return z3.Or(
        z3.And(st.regs[0] == bv64(0), z3.Or(v == bv64(0), v == bv64(1))),
        st.regs[0] == bv64(_RPC_INVPAR),
    )


register_spec(ProofSpec(
    name="mako_oprpc_parse_bool_param",
    setup=_setup_parse_bool,
    postcond=_post_parse_bool,
    call_handler=_ext_call_handler,
))


def _setup_parse_peer16(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("buf", bv64(0x10000000), bv64(4096), writable=False))
    st.regions.append(MemRegion("out", bv64(0x20000000), bv64(16), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[4] = bv64(0x20000000)
    poff, plen, blen = st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    st.path_conds.append(z3.ULE(poff, blen))
    st.path_conds.append(z3.ULE(plen, blen - poff))


register_spec(ProofSpec(
    name="mako_oprpc_parse_peer16_param",
    setup=_setup_parse_peer16,
    postcond=lambda _e, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_RPC_INVPAR)),
    call_handler=_ext_call_handler,
))


# ---------------------------------------------------------------------------
# 6..8: Method routing
# ---------------------------------------------------------------------------


def _setup_route(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("name", bv64(0x10000000), bv64(256), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))


register_spec(ProofSpec(
    name="mako_oprpc_route_ext_admin",
    setup=_setup_route,
    postcond=lambda _e, st: z3.Or(
        z3.And(z3.UGE(st.regs[0], bv64(8)), z3.ULE(st.regs[0], bv64(12))),
        st.regs[0] == bv64(_ERR_NF),
    ),
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_route_opp2p",
    setup=_setup_route,
    postcond=lambda _e, st: z3.Or(
        z3.And(z3.UGE(st.regs[0], bv64(13)), z3.ULE(st.regs[0], bv64(20))),
        st.regs[0] == bv64(_ERR_NF),
    ),
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_route_method_ext",
    setup=_setup_route,
    postcond=lambda _e, st: z3.Or(
        z3.And(z3.UGE(st.regs[0], bv64(1)), z3.ULE(st.regs[0], bv64(20))),
        st.regs[0] == bv64(_ERR_NF),
    ),
    call_handler=_ext_call_handler,
))


# ---------------------------------------------------------------------------
# 9..16: Peer counting & opp2p JSON serializers
# ---------------------------------------------------------------------------


def _setup_count_active(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("pt", bv64(0x10000000), bv64(_PT_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)


def _inv_count_active(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = st.regs[1]
    return z3.And(
        st.regs[0] == entry.regs[0],
        cnt == load_le(entry.mem, entry.regs[0] + bv64(_PT_COUNT), 8),
        z3.ULE(cnt, bv64(_PEER_CAP)),
        st.regs[2] == entry.regs[0] + bv64(_PT_ENTRIES),
        z3.ULE(st.regs[3], cnt),
        z3.ULE(st.regs[4], st.regs[3]),
        st.regs[5] == bv64(_PEER_ENTRY_SIZE),
    )


def _post_count_active(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, entry.regs[0] + bv64(_PT_COUNT), 8)
    return z3.If(
        z3.UGT(cnt, bv64(_PEER_CAP)),
        st.regs[0] == bv64(_ERR_INV),
        z3.ULE(st.regs[0], cnt),
    )


register_spec(ProofSpec(
    name="mako_oprpc_count_active_peers",
    setup=_setup_count_active,
    postcond=_post_count_active,
    loops=(
        LoopInvariant(
            label=".Lcap_loop",
            invariant=_inv_count_active,
            variant=lambda _e, st: st.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 6, 7),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_oprpc_write_peer_scores",
    setup=_setup_writer_only,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_write_peer_info",
    setup=_setup_write_peer16,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))


def _setup_write_blocked_list(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("gater", bv64(0x20000000), bv64(_GATER_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)


def _inv_write_blocked_list(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == entry.sp - bv64(48),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        st.regs[19] == entry.regs[0],
        st.regs[20] == entry.regs[1] + bv64(_GATER_BLK_PEERS),
        z3.ULE(st.regs[21], bv64(_GATER_CAP)),
        z3.ULE(st.regs[22], st.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_oprpc_write_blocked_list",
    setup=_setup_write_blocked_list,
    postcond=lambda _e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == bv64(_ERR_BND), st.regs[0] == bv64(_ERR_INV),
    ),
    loops=(
        LoopInvariant(
            label=".Lwbl_loop",
            invariant=_inv_write_blocked_list,
            variant=lambda _e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 22),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    call_handler=_ext_call_handler,
))


def _setup_write_pfx_u64(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("pfx", bv64(0x20000000), bv64(256), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(256)))


register_spec(ProofSpec(
    name="mako_oprpc_write_pfx_u64",
    setup=_setup_write_pfx_u64,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))


def _setup_write_peer_stats(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("pt", bv64(0x20000000), bv64(_PT_SIZE), writable=False))
    st.regions.append(MemRegion("gater", bv64(0x30000000), bv64(_GATER_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)


register_spec(ProofSpec(
    name="mako_oprpc_write_peer_stats",
    setup=_setup_write_peer_stats,
    postcond=lambda _e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == bv64(_ERR_BND), st.regs[0] == bv64(_ERR_INV),
    ),
    call_handler=_ext_call_handler,
))


def _setup_write_dump_entry(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("w", bv64(0x10000000), bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("ent", bv64(0x20000000), bv64(_PEER_ENTRY_SIZE), writable=False))
    st.regions.append(MemRegion("gater", bv64(0x30000000), bv64(_GATER_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)


register_spec(ProofSpec(
    name="mako_oprpc_write_peer_dump_entry",
    setup=_setup_write_dump_entry,
    postcond=_post_ok_or_bnd,
    call_handler=_ext_call_handler,
))


def _inv_write_peer_dump(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == entry.sp - bv64(96),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == entry.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == entry.regs[24],
        load_le(st.mem, st.sp + bv64(64), 8) == entry.regs[25],
        load_le(st.mem, st.sp + bv64(72), 8) == entry.regs[26],
        load_le(st.mem, st.sp + bv64(80), 8) == entry.regs[27],
        st.regs[19] == entry.regs[0],
        st.regs[20] == entry.regs[1] + bv64(_PT_ENTRIES),
        st.regs[21] == entry.regs[2],
        st.regs[22] == entry.regs[3],
        st.regs[23] == entry.regs[4],
        z3.ULE(st.regs[24], bv64(_PEER_CAP)),
        z3.ULE(st.regs[25], st.regs[24]),
        z3.ULE(st.regs[26], bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_oprpc_write_peer_dump",
    setup=_setup_write_peer_stats,
    postcond=lambda _e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == bv64(_ERR_BND), st.regs[0] == bv64(_ERR_INV),
    ),
    loops=(
        LoopInvariant(
            label=".Lwpd_loop",
            invariant=_inv_write_peer_dump,
            variant=lambda _e, st: st.regs[24] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 25, 26),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    call_handler=_ext_call_handler,
))


# ---------------------------------------------------------------------------
# 17..23: Executors, dispatcher, unified request handler, & ConsensusNode wiring
# ---------------------------------------------------------------------------


def _setup_exec_ext(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("buf", bv64(0x10000000), bv64(4096), writable=False))
    st.regions.append(MemRegion("req", bv64(0x18000000), bv64(_RPC_REQ_SIZE), writable=False))
    st.regions.append(MemRegion("ext", bv64(0x20000000), bv64(_OPRPC_EXT_SIZE), writable=True))
    st.regions.append(MemRegion("base", bv64(0x24000000), bv64(_OPRPC_CTX_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", bv64(0x28000000), bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("seq", bv64(0x2C000000), bv64(_SEQ_SIZE), writable=True))
    st.regions.append(MemRegion("pt", bv64(0x30000000), bv64(_PT_SIZE), writable=False))
    st.regions.append(MemRegion("gater", bv64(0x34000000), bv64(_GATER_SIZE), writable=True))
    st.regions.append(MemRegion("self", bv64(0x38000000), bv64(16), writable=False))
    st.regions.append(MemRegion("rw", bv64(0x3C000000), bv64(_JW_SIZE), writable=True))
    st.regs[1] = bv64(0x10000000)
    st.regs[3] = bv64(0x18000000)
    st.regs[4] = bv64(0x20000000)
    st.regs[5] = bv64(0x3C000000)
    blen = st.regs[2]
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    poff = load_le(st.mem, bv64(0x18000000 + _RPC_REQ_POFF), 8)
    plen = load_le(st.mem, bv64(0x18000000 + _RPC_REQ_PLEN), 8)
    st.path_conds.append(z3.ULE(poff, blen))
    st.path_conds.append(z3.ULE(plen, blen - poff))
    st.mem = store_le(st.mem, bv64(0x20000000 + _OPRPC_EXT_BASE), bv64(0x24000000), 8)
    st.mem = store_le(st.mem, bv64(0x20000000 + _OPRPC_EXT_PEERS), bv64(0x30000000), 8)
    st.mem = store_le(st.mem, bv64(0x20000000 + _OPRPC_EXT_GATER), bv64(0x34000000), 8)
    st.mem = store_le(st.mem, bv64(0x20000000 + _OPRPC_EXT_SELF_ID), bv64(0x38000000), 8)
    st.mem = store_le(st.mem, bv64(0x24000000 + _OPRPC_CTX_CFG), bv64(0x28000000), 8)
    st.mem = store_le(st.mem, bv64(0x24000000 + _OPRPC_CTX_SEQ), bv64(0x2C000000), 8)


def _post_exec_code(_e: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(
        r == bv64(0), r == bv64(_ERR_BND),
        r == bv64(_RPC_NOMETH), r == bv64(_RPC_INVPAR), r == bv64(_RPC_SRV),
    )


register_spec(ProofSpec(
    name="mako_oprpc_exec_ext_admin",
    setup=_setup_exec_ext,
    postcond=_post_exec_code,
    call_handler=_ext_call_handler,
))


def _setup_exec_opp2p_mutate(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("buf", bv64(0x10000000), bv64(4096), writable=False))
    st.regions.append(MemRegion("req", bv64(0x18000000), bv64(_RPC_REQ_SIZE), writable=False))
    st.regions.append(MemRegion("gater", bv64(0x34000000), bv64(_GATER_SIZE), writable=True))
    st.regions.append(MemRegion("rw", bv64(0x3C000000), bv64(_JW_SIZE), writable=True))
    st.regs[1] = bv64(0x10000000)
    st.regs[3] = bv64(0x18000000)
    st.regs[4] = bv64(0x34000000)
    st.regs[5] = bv64(0x3C000000)
    blen = st.regs[2]
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    poff = load_le(st.mem, bv64(0x18000000 + _RPC_REQ_POFF), 8)
    plen = load_le(st.mem, bv64(0x18000000 + _RPC_REQ_PLEN), 8)
    st.path_conds.append(z3.ULE(poff, blen))
    st.path_conds.append(z3.ULE(plen, blen - poff))


register_spec(ProofSpec(
    name="mako_oprpc_exec_opp2p_mutate",
    setup=_setup_exec_opp2p_mutate,
    postcond=_post_exec_code,
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_exec_opp2p",
    setup=_setup_exec_ext,
    postcond=_post_exec_code,
    call_handler=_ext_call_handler,
))

register_spec(ProofSpec(
    name="mako_oprpc_dispatch_ext",
    setup=_setup_exec_ext,
    postcond=_post_exec_code,
    call_handler=_ext_call_handler,
))


def _setup_handle_req_ext(st: SymState) -> None:
    _pin_stack(st)
    _attach_ext_strs(st)
    st.regions.append(MemRegion("ext", bv64(0x10000000), bv64(_OPRPC_EXT_SIZE), writable=True))
    st.regions.append(MemRegion("req", bv64(0x20000000), bv64(8192), writable=False))
    st.regions.append(MemRegion("resp", bv64(0x30000000), bv64(8192), writable=True))
    st.regions.append(MemRegion("scr", bv64(0x40000000), bv64(8192), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)
    st.regs[5] = bv64(0x40000000)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(8192)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(8192)))
    st.path_conds.append(z3.ULE(st.regs[6], bv64(8192)))


register_spec(ProofSpec(
    name="mako_oprpc_handle_request_ext",
    stack_limit=384,
    setup=_setup_handle_req_ext,
    postcond=lambda _e, st: z3.Or(
        z3.ULE(st.regs[0], bv64(1 << 30)),
        st.regs[0] == bv64(_ERR_BND),
    ),
    call_handler=_ext_call_handler,
))


def _setup_cnode_init_rpc_ext(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("node", bv64(0x10000000), bv64(_CNODE_SIZE), writable=True))
    st.regions.append(MemRegion("ext", bv64(0x20000000), bv64(_OPRPC_EXT_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)


def _post_cnode_init_rpc_ext(entry: SymState, st: SymState) -> z3.BoolRef:
    ext = entry.regs[1]
    node = entry.regs[0]
    exp_cond = z3.If(entry.regs[4] != bv64(0), bv64(1), bv64(0))
    return z3.And(
        st.regs[0] == bv64(0),
        load_le(st.mem, ext + bv64(_OPRPC_EXT_BASE), 8) == node + bv64(_CNODE_RPC_CTX),
        load_le(st.mem, ext + bv64(_OPRPC_EXT_PEERS), 8) == node + bv64(_CNODE_PEERS),
        load_le(st.mem, ext + bv64(_OPRPC_EXT_GATER), 8) == entry.regs[2],
        load_le(st.mem, ext + bv64(_OPRPC_EXT_SELF_ID), 8) == entry.regs[3],
        load_le(st.mem, ext + bv64(_OPRPC_EXT_COND_EN), 8) == exp_cond,
        load_le(st.mem, ext + bv64(_OPRPC_EXT_LEADER_OVRD), 8) == bv64(0),
        load_le(st.mem, ext + bv64(_OPRPC_EXT_P2P_EN), 8) == bv64(1),
        load_le(st.mem, ext + bv64(_OPRPC_EXT_NODE), 8) == node,
    )


register_spec(ProofSpec(
    name="mako_cnode_init_rpc_ext",
    setup=_setup_cnode_init_rpc_ext,
    postcond=_post_cnode_init_rpc_ext,
))


def _setup_cnode_handle_rpc_ext(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("node", bv64(0x10000000), bv64(_CNODE_SIZE), writable=True))
    st.regions.append(MemRegion("ext", bv64(0x18000000), bv64(_OPRPC_EXT_SIZE), writable=True))
    st.regions.append(MemRegion("req", bv64(0x20000000), bv64(8192), writable=False))
    st.regions.append(MemRegion("resp", bv64(0x30000000), bv64(8192), writable=True))
    st.regions.append(MemRegion("scr", bv64(0x40000000), bv64(8192), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x18000000)
    st.regs[2] = bv64(0x20000000)
    st.regs[4] = bv64(0x30000000)
    st.regs[6] = bv64(0x40000000)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(8192)))
    st.path_conds.append(z3.ULE(st.regs[5], bv64(8192)))
    st.path_conds.append(z3.ULE(st.regs[7], bv64(8192)))


def _post_cnode_handle_rpc_ext(entry: SymState, st: SymState) -> z3.BoolRef:
    adm = load_le(entry.mem, bv64(0x10000000 + _CNODE_ADMIN_EN), 8)
    synced = load_le(st.mem, bv64(0x10000000 + _CNODE_RPC_CTX + _OPRPC_CTX_ADMIN_EN), 8)
    return z3.And(
        synced == adm,
        z3.Or(z3.ULE(st.regs[0], entry.regs[5]), st.regs[0] == bv64(_ERR_BND)),
    )


register_spec(ProofSpec(
    name="mako_cnode_handle_rpc_ext",
    setup=_setup_cnode_handle_rpc_ext,
    postcond=_post_cnode_handle_rpc_ext,
    call_handler=_ext_call_handler,
))
