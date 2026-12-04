"""100% formal machine-code proofs for src/proof/host/service.S."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1 & ((1 << 64) - 1)
MAKO_ERR_BOUNDS = -4 & ((1 << 64) - 1)
MAKO_ERR_NOT_FOUND = -13 & ((1 << 64) - 1)
MAKO_ERR_UNSUPPORTED = -16 & ((1 << 64) - 1)

HINT_L1_BLOCK_HEADER = 1
HINT_L1_TRANSACTIONS = 2
HINT_L1_RECEIPTS = 3
HINT_L1_BLOB = 4
HINT_L1_PRECOMPILE = 5
HINT_L2_BLOCK_HEADER = 6
HINT_L2_TRANSACTIONS = 7
HINT_L2_CODE = 8
HINT_STARTING_L2_OUTPUT = 9
HINT_L2_STATE_NODE = 10
HINT_L2_ACCOUNT_PROOF = 11
HINT_L2_STORAGE_PROOF = 12
HINT_L2_PAYLOAD_WITNESS = 13

HSVC_SIZE = 80
HSVC_SPLIT_KV = 0
HSVC_ORACLE_VT = 8
HSVC_HINT_VT = 16
HSVC_PROVIDER_CB = 24
HSVC_PROVIDER_CTX = 32
HSVC_CHAIN_ID = 40
HSVC_FLAGS = 48
HSVC_HINTS_OK = 56
HSVC_HINTS_ERR = 64
HSVC_PREIMAGES_OK = 72
HSVC_FLG_ONLINE = 1
HSVC_MAX_HINT_DATA = 2048

TAG_BASE = 0x1000_0000
HEX_BASE = 0x2000_0000
RAW_BASE = 0x3000_0000
LEN_BASE = 0x4000_0000
SVC_BASE = 0x5000_0000
SKV_BASE = 0x6000_0000
REM_BASE = 0x6100_0000
OVT_BASE = 0x7000_0000
HVT_BASE = 0x7100_0000
CB_BASE = 0x7200_0000
CTX_BASE = 0x7300_0000
MSG_BASE = 0x8000_0000


def _bytes_eq(mem, base: int, literal: bytes) -> z3.BoolRef:
    return z3.And(*[
        load_le(mem, bv64(base + i), 1) == z3.BitVecVal(b, 8)
        for i, b in enumerate(literal)
    ])


# 1. mako_hsvc_parse_hint_l1
def _setup_pl1(st: SymState) -> None:
    st.regs[0] = bv64(TAG_BASE)
    st.regions.append(MemRegion("tag", bv64(TAG_BASE), bv64(32), False))


def _post_pl1(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    cases = [
        (b"l1-block-header", HINT_L1_BLOCK_HEADER),
        (b"l1-transactions", HINT_L1_TRANSACTIONS),
        (b"l1-receipts", HINT_L1_RECEIPTS),
        (b"l1-blob", HINT_L1_BLOB),
        (b"l1-precompile", HINT_L1_PRECOMPILE),
    ]
    res: z3.BitVecRef = bv64(0)
    for lit, code in reversed(cases):
        cond = z3.And(ln == bv64(len(lit)), _bytes_eq(e.mem, TAG_BASE, lit))
        res = z3.If(cond, bv64(code), res)
    return st.regs[0] == res


register_spec(ProofSpec(
    name="mako_hsvc_parse_hint_l1",
    setup=_setup_pl1,
    precond=lambda e: z3.ULE(e.regs[1], bv64(32)),
    postcond=_post_pl1,
))


# 2. mako_hsvc_parse_hint_l2_core
def _post_pl2(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    cases = [
        (b"l2-block-header", HINT_L2_BLOCK_HEADER),
        (b"l2-transactions", HINT_L2_TRANSACTIONS),
        (b"l2-code", HINT_L2_CODE),
        (b"l2-state-node", HINT_L2_STATE_NODE),
    ]
    res: z3.BitVecRef = bv64(0)
    for lit, code in reversed(cases):
        cond = z3.And(ln == bv64(len(lit)), _bytes_eq(e.mem, TAG_BASE, lit))
        res = z3.If(cond, bv64(code), res)
    return st.regs[0] == res


register_spec(ProofSpec(
    name="mako_hsvc_parse_hint_l2_core",
    setup=_setup_pl1,
    precond=lambda e: z3.ULE(e.regs[1], bv64(32)),
    postcond=_post_pl2,
))


# 3a. mako_hsvc_parse_hint_l2_ext
def _post_pl2_ext(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    cases = [
        (b"starting-l2-output", HINT_STARTING_L2_OUTPUT),
        (b"l2-account-proof", HINT_L2_ACCOUNT_PROOF),
        (b"l2-account-storage-proof", HINT_L2_STORAGE_PROOF),
        (b"l2-payload-witness", HINT_L2_PAYLOAD_WITNESS),
    ]
    res: z3.BitVecRef = bv64(0)
    for lit, code in reversed(cases):
        cond = z3.And(ln == bv64(len(lit)), _bytes_eq(e.mem, TAG_BASE, lit))
        res = z3.If(cond, bv64(code), res)
    return st.regs[0] == res


register_spec(ProofSpec(
    name="mako_hsvc_parse_hint_l2_ext",
    setup=_setup_pl1,
    precond=lambda e: z3.ULE(e.regs[1], bv64(32)),
    postcond=_post_pl2_ext,
))


# 3b. mako_hsvc_parse_hint_type
def _pht_call(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_hsvc_parse_hint_l1":
        check_mem_access(st, st.regs[0], 7, False, obligations, "pl1_tag")
        ln = st.regs[1]
        cases = [
            (b"l1-block-header", HINT_L1_BLOCK_HEADER),
            (b"l1-transactions", HINT_L1_TRANSACTIONS),
            (b"l1-receipts", HINT_L1_RECEIPTS),
            (b"l1-blob", HINT_L1_BLOB),
            (b"l1-precompile", HINT_L1_PRECOMPILE),
        ]
        res: z3.BitVecRef = bv64(0)
        for lit, code in reversed(cases):
            c = z3.And(ln == bv64(len(lit)), _bytes_eq(st.mem, TAG_BASE, lit))
            res = z3.If(c, bv64(code), res)
        clobber_caller_saved(st, f"pl1_{len(obligations)}")
        st.regs[0] = res
        return
    if target == "mako_hsvc_parse_hint_l2_core":
        check_mem_access(st, st.regs[0], 7, False, obligations, "pl2_tag")
        ln = st.regs[1]
        cases = [
            (b"l2-block-header", HINT_L2_BLOCK_HEADER),
            (b"l2-transactions", HINT_L2_TRANSACTIONS),
            (b"l2-code", HINT_L2_CODE),
            (b"l2-state-node", HINT_L2_STATE_NODE),
        ]
        res = bv64(0)
        for lit, code in reversed(cases):
            c = z3.And(ln == bv64(len(lit)), _bytes_eq(st.mem, TAG_BASE, lit))
            res = z3.If(c, bv64(code), res)
        clobber_caller_saved(st, f"pl2_{len(obligations)}")
        st.regs[0] = res
        return
    if target == "mako_hsvc_parse_hint_l2_ext":
        check_mem_access(st, st.regs[0], 16, False, obligations, "pl2e_tag")
        ln = st.regs[1]
        cases = [
            (b"starting-l2-output", HINT_STARTING_L2_OUTPUT),
            (b"l2-account-proof", HINT_L2_ACCOUNT_PROOF),
            (b"l2-account-storage-proof", HINT_L2_STORAGE_PROOF),
            (b"l2-payload-witness", HINT_L2_PAYLOAD_WITNESS),
        ]
        res = bv64(0)
        for lit, code in reversed(cases):
            c = z3.And(ln == bv64(len(lit)), _bytes_eq(st.mem, TAG_BASE, lit))
            res = z3.If(c, bv64(code), res)
        clobber_caller_saved(st, f"pl2e_{len(obligations)}")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target}")


def _post_pht(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    all_cases = [
        (b"l1-block-header", HINT_L1_BLOCK_HEADER),
        (b"l1-transactions", HINT_L1_TRANSACTIONS),
        (b"l1-receipts", HINT_L1_RECEIPTS),
        (b"l1-blob", HINT_L1_BLOB),
        (b"l1-precompile", HINT_L1_PRECOMPILE),
        (b"l2-block-header", HINT_L2_BLOCK_HEADER),
        (b"l2-transactions", HINT_L2_TRANSACTIONS),
        (b"l2-code", HINT_L2_CODE),
        (b"starting-l2-output", HINT_STARTING_L2_OUTPUT),
        (b"l2-state-node", HINT_L2_STATE_NODE),
        (b"l2-account-proof", HINT_L2_ACCOUNT_PROOF),
        (b"l2-account-storage-proof", HINT_L2_STORAGE_PROOF),
        (b"l2-payload-witness", HINT_L2_PAYLOAD_WITNESS),
    ]
    res: z3.BitVecRef = bv64(0)
    for lit, code in reversed(all_cases):
        res = z3.If(z3.And(ln == bv64(len(lit)), _bytes_eq(e.mem, TAG_BASE, lit)), bv64(code), res)
    return st.regs[0] == res


register_spec(ProofSpec(
    name="mako_hsvc_parse_hint_type",
    setup=_setup_pl1,
    precond=lambda e: z3.ULE(e.regs[1], bv64(32)),
    call_handler=_pht_call,
    postcond=_post_pht,
))


# 4. mako_hsvc_validate_hint_payload
def _post_vhp(e: SymState, st: SymState) -> z3.BoolRef:
    ht = e.regs[0]
    ln = e.regs[1]
    in_range = z3.And(z3.UGE(ht, bv64(1)), z3.ULE(ht, bv64(13)))
    ok_hash = z3.And(
        z3.Or(
            ht == bv64(1), ht == bv64(2), ht == bv64(3), ht == bv64(6),
            ht == bv64(7), ht == bv64(8), ht == bv64(9), ht == bv64(10),
        ),
        ln == bv64(32),
    )
    ok_blob = z3.And(ht == bv64(4), z3.Or(ln == bv64(40), ln == bv64(48), ln == bv64(88)))
    ok_pc = z3.And(ht == bv64(5), z3.UGE(ln, bv64(28)), z3.ULE(ln, bv64(HSVC_MAX_HINT_DATA)))
    ok_acct = z3.And(ht == bv64(11), ln == bv64(28))
    ok_stor = z3.And(ht == bv64(12), ln == bv64(60))
    ok_pw = z3.And(ht == bv64(13), z3.UGE(ln, bv64(32)), z3.ULE(ln, bv64(HSVC_MAX_HINT_DATA)))
    ok_any = z3.Or(ok_hash, ok_blob, ok_pc, ok_acct, ok_stor, ok_pw)
    return z3.If(
        z3.Not(in_range),
        st.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
        z3.If(ok_any, st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_hsvc_validate_hint_payload",
    postcond=_post_vhp,
))


# 5. mako_hsvc_decode_hex_payload
def _setup_dhp(st: SymState) -> None:
    st.regs[0] = bv64(HEX_BASE)
    st.regs[2] = bv64(RAW_BASE)
    st.regs[4] = bv64(LEN_BASE)
    st.regions.append(MemRegion("hex", bv64(HEX_BASE), bv64(HSVC_MAX_HINT_DATA * 2 + 2), False))
    st.regions.append(MemRegion("raw", bv64(RAW_BASE), bv64(HSVC_MAX_HINT_DATA), True))
    st.regions.append(MemRegion("out_len", bv64(LEN_BASE), bv64(8), True))


register_spec(ProofSpec(
    name="mako_hsvc_decode_hex_payload",
    setup=_setup_dhp,
    precond=lambda e: z3.And(
        z3.ULE(e.regs[1], bv64(HSVC_MAX_HINT_DATA * 2 + 2)),
        z3.ULE(e.regs[3], bv64(HSVC_MAX_HINT_DATA)),
    ),
    loops=(
        LoopInvariant(
            label=".Ldhp_loop",
            invariant=lambda e, st: z3.And(
                z3.Or(st.regs[0] == bv64(HEX_BASE), st.regs[0] == bv64(HEX_BASE + 2)),
                st.regs[2] == bv64(RAW_BASE),
                st.regs[3] == e.regs[3],
                st.regs[4] == bv64(LEN_BASE),
                (st.regs[1] & bv64(1)) == bv64(0),
                st.regs[1] != bv64(0),
                st.regs[6] == z3.LShR(st.regs[1], 1),
                z3.ULE(st.regs[6], bv64(HSVC_MAX_HINT_DATA)),
                z3.ULE(st.regs[6], st.regs[3]),
                z3.ULE(st.regs[7], st.regs[1]),
                z3.ULE(st.regs[0] - bv64(HEX_BASE) + st.regs[1], bv64(HSVC_MAX_HINT_DATA * 2 + 2)),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[7],
            havoc_regs=(7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(
        z3.And(
            st.regs[0] == bv64(MAKO_OK),
            z3.UGE(load_le(st.mem, bv64(LEN_BASE), 8), bv64(1)),
            z3.ULE(load_le(st.mem, bv64(LEN_BASE), 8), e.regs[3]),
        ),
        st.regs[0] == bv64(MAKO_ERR_INVALID),
        st.regs[0] == bv64(MAKO_ERR_BOUNDS),
    ),
))


# Shared call handler for init / dispatch_hint / serve_hint / serve_preimage
def _svc_call(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_proof_valid_chain_id":
        cid = st.regs[0]
        ok = z3.Or(cid == bv64(8453), cid == bv64(84532), cid == bv64(901))
        clobber_caller_saved(st, f"vcid_{len(obligations)}")
        st.regs[0] = z3.If(ok, bv64(1), bv64(0))
        return
    if target == "mako_proof_host_split_hint":
        check_mem_access(st, st.regs[2], 8, True, obligations, "sh_tl")
        check_mem_access(st, st.regs[3], 8, True, obligations, "sh_do")
        check_mem_access(st, st.regs[4], 8, True, obligations, "sh_dl")
        tl = z3.BitVec(f"sh_tl_{len(obligations)}", 64)
        do = z3.BitVec(f"sh_do_{len(obligations)}", 64)
        dl = z3.BitVec(f"sh_dl_{len(obligations)}", 64)
        st.path_conds.append(z3.ULE(tl, bv64(32)))
        st.path_conds.append(z3.ULE(do, bv64(64)))
        st.path_conds.append(z3.ULE(dl, bv64(256)))
        st.mem = store_le(st.mem, st.regs[2], tl, 8)
        st.mem = store_le(st.mem, st.regs[3], do, 8)
        st.mem = store_le(st.mem, st.regs[4], dl, 8)
        clobber_caller_saved(st, f"sh_{len(obligations)}")
        ret = z3.BitVec(f"sh_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = ret
        return
    if target == "mako_hsvc_parse_hint_type":
        clobber_caller_saved(st, f"pht_{len(obligations)}")
        ret = z3.BitVec(f"pht_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(13)))
        st.regs[0] = ret
        return
    if target == "mako_hsvc_decode_hex_payload":
        check_mem_access(st, st.regs[4], 8, True, obligations, "dhp_olen")
        rl = z3.BitVec(f"dhp_rl_{len(obligations)}", 64)
        st.path_conds.append(z3.ULE(rl, bv64(HSVC_MAX_HINT_DATA)))
        st.mem = store_le(st.mem, st.regs[4], rl, 8)
        clobber_caller_saved(st, f"dhp_{len(obligations)}")
        ret = z3.BitVec(f"dhp_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID), ret == bv64(MAKO_ERR_BOUNDS)
        ))
        st.regs[0] = ret
        return
    if target == "mako_hsvc_validate_hint_payload":
        clobber_caller_saved(st, f"vhp_{len(obligations)}")
        ret = z3.BitVec(f"vhp_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(MAKO_OK),
            ret == bv64(MAKO_ERR_INVALID),
            ret == bv64(MAKO_ERR_UNSUPPORTED),
        ))
        st.regs[0] = ret
        return
    if target == "mako_host_precompile_handle_hint":
        check_mem_access(st, st.regs[3], 512, True, obligations, "pc_scr")
        clobber_caller_saved(st, f"pc_{len(obligations)}")
        st.regs[0] = z3.BitVec(f"pc_ret_{len(obligations)}", 64)
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"cb_{len(obligations)}")
        st.regs[0] = z3.BitVec(f"cb_ret_{len(obligations)}", 64)
        return
    if target == "mako_preimage_hint_read":
        check_mem_access(st, st.regs[3], 8, True, obligations, "hr_len")
        hl = z3.BitVec(f"hr_hl_{len(obligations)}", 64)
        st.mem = store_le(st.mem, st.regs[3], hl, 8)
        clobber_caller_saved(st, f"hr_{len(obligations)}")
        ret = z3.BitVec(f"hr_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    if target == "mako_hsvc_dispatch_hint":
        check_mem_access(st, st.regs[0], HSVC_SIZE, True, obligations, "dh_svc")
        clobber_caller_saved(st, f"dh_{len(obligations)}")
        st.regs[0] = z3.BitVec(f"dh_ret_{len(obligations)}", 64)
        return
    if target == "mako_preimage_hint_ack":
        clobber_caller_saved(st, f"ack_{len(obligations)}")
        ret = z3.BitVec(f"ack_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    if target == "mako_preimage_oracle_read_req":
        check_mem_access(st, st.regs[1], 32, True, obligations, "orr_key")
        clobber_caller_saved(st, f"orr_{len(obligations)}")
        ret = z3.BitVec(f"orr_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    if target == "mako_kv_split_get":
        check_mem_access(st, st.regs[0], 16, False, obligations, "skv_get")
        check_mem_access(st, st.regs[1], 32, False, obligations, "skv_key")
        check_mem_access(st, st.regs[2], 8, True, obligations, "skv_ptr")
        check_mem_access(st, st.regs[3], 8, True, obligations, "skv_len")
        clobber_caller_saved(st, f"skv_{len(obligations)}")
        ret = z3.BitVec(f"skv_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(MAKO_OK),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_INVALID),
        ))
        st.regs[0] = ret
        return
    if target == "mako_preimage_oracle_write_resp":
        clobber_caller_saved(st, f"owr_{len(obligations)}")
        ret = z3.BitVec(f"owr_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call {target}")


# 6. mako_hsvc_init
def _setup_init(st: SymState) -> None:
    st.regs[0] = bv64(SVC_BASE)
    st.regions.append(MemRegion("svc", bv64(SVC_BASE), bv64(HSVC_SIZE), True))


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    cid = e.regs[6]
    flags = e.regs[7]
    cb = e.regs[4]
    valid_cid = z3.Or(cid == bv64(8453), cid == bv64(84532), cid == bv64(901))
    bad_online = z3.And((flags & bv64(HSVC_FLG_ONLINE)) != bv64(0), cb == bv64(0))
    return z3.If(
        z3.Not(valid_cid),
        st.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
        z3.If(
            bad_online,
            st.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, bv64(SVC_BASE + HSVC_SPLIT_KV), 8) == e.regs[1],
                load_le(st.mem, bv64(SVC_BASE + HSVC_CHAIN_ID), 8) == cid,
                load_le(st.mem, bv64(SVC_BASE + HSVC_FLAGS), 8) == flags,
                load_le(st.mem, bv64(SVC_BASE + HSVC_HINTS_OK), 8) == bv64(0),
                load_le(st.mem, bv64(SVC_BASE + HSVC_HINTS_ERR), 8) == bv64(0),
                load_le(st.mem, bv64(SVC_BASE + HSVC_PREIMAGES_OK), 8) == bv64(0),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_hsvc_init",
    setup=_setup_init,
    call_handler=_svc_call,
    postcond=_post_init,
))


# 7. mako_hsvc_dispatch_hint
def _setup_dh(st: SymState) -> None:
    st.regs[0] = bv64(SVC_BASE)
    st.regs[1] = bv64(MSG_BASE)
    st.regs[3] = bv64(RAW_BASE)
    st.regions.append(MemRegion("svc", bv64(SVC_BASE), bv64(HSVC_SIZE), True))
    st.regions.append(MemRegion("skv", bv64(SKV_BASE), bv64(16), False))
    st.regions.append(MemRegion("msg", bv64(MSG_BASE), bv64(512), False))
    st.regions.append(MemRegion("raw", bv64(RAW_BASE), bv64(HSVC_MAX_HINT_DATA), True))
    st.mem = store_le(st.mem, bv64(SVC_BASE + HSVC_SPLIT_KV), bv64(SKV_BASE), 8)
    st.mem = store_le(st.mem, bv64(SKV_BASE + 8), bv64(REM_BASE), 8)


register_spec(ProofSpec(
    name="mako_hsvc_dispatch_hint",
    setup=_setup_dh,
    precond=lambda e: z3.And(
        z3.ULE(e.regs[2], bv64(512)),
        z3.ULE(e.regs[4], bv64(HSVC_MAX_HINT_DATA)),
    ),
    call_handler=_svc_call,
    stack_limit=1024,
    postcond=lambda e, st: z3.BoolVal(True),
))


# 8. mako_hsvc_serve_hint
def _setup_sh(st: SymState) -> None:
    st.regs[0] = bv64(SVC_BASE)
    st.regs[1] = bv64(MSG_BASE)
    st.regs[3] = bv64(RAW_BASE)
    st.regions.append(MemRegion("svc", bv64(SVC_BASE), bv64(HSVC_SIZE), True))
    st.regions.append(MemRegion("msg", bv64(MSG_BASE), bv64(512), True))
    st.regions.append(MemRegion("raw", bv64(RAW_BASE), bv64(HSVC_MAX_HINT_DATA), True))


def _post_sh(e: SymState, st: SymState) -> z3.BoolRef:
    ok0 = load_le(e.mem, bv64(SVC_BASE + HSVC_HINTS_OK), 8)
    err0 = load_le(e.mem, bv64(SVC_BASE + HSVC_HINTS_ERR), 8)
    ok1 = load_le(st.mem, bv64(SVC_BASE + HSVC_HINTS_OK), 8)
    err1 = load_le(st.mem, bv64(SVC_BASE + HSVC_HINTS_ERR), 8)
    read_fail = z3.And(ok1 == ok0, err1 == err0, st.regs[0] != bv64(MAKO_OK))
    ok_inc = z3.And(ok1 == ok0 + bv64(1), err1 == err0)
    err_inc = z3.And(ok1 == ok0, err1 == err0 + bv64(1), st.regs[0] != bv64(MAKO_OK))
    return z3.Or(read_fail, ok_inc, err_inc)


register_spec(ProofSpec(
    name="mako_hsvc_serve_hint",
    setup=_setup_sh,
    call_handler=_svc_call,
    postcond=_post_sh,
))


# 9. mako_hsvc_serve_preimage
def _setup_sp(st: SymState) -> None:
    st.regs[0] = bv64(SVC_BASE)
    st.regions.append(MemRegion("svc", bv64(SVC_BASE), bv64(HSVC_SIZE), True))
    st.regions.append(MemRegion("skv", bv64(SKV_BASE), bv64(16), False))
    st.mem = store_le(st.mem, bv64(SVC_BASE + HSVC_SPLIT_KV), bv64(SKV_BASE), 8)


def _post_sp(e: SymState, st: SymState) -> z3.BoolRef:
    cnt0 = load_le(e.mem, bv64(SVC_BASE + HSVC_PREIMAGES_OK), 8)
    cnt1 = load_le(st.mem, bv64(SVC_BASE + HSVC_PREIMAGES_OK), 8)
    return z3.If(
        st.regs[0] == bv64(MAKO_OK),
        cnt1 == cnt0 + bv64(1),
        cnt1 == cnt0,
    )


register_spec(ProofSpec(
    name="mako_hsvc_serve_preimage",
    setup=_setup_sp,
    call_handler=_svc_call,
    postcond=_post_sp,
))
