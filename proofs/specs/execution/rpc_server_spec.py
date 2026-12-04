"""100% formal machine-code proofs for src/execution/rpc/server.S (52 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_OOG = bv64(-7)
_ERR_CRYPTO = bv64(-15)
_ERR_NOT_FOUND = bv64(-13)
_ERR_FULL = bv64(-14)
_RPC_ERR_MNF = bv64(-32601)
_RPC_ERR_INVP = bv64(-32602)
_RPC_ERR_INT = bv64(-32603)
_ETH_ERR_REVERT = bv64(-32000)

_HDR_SIZE = 720
_TX_SIZE = 384
_DB_STATE_SIZE = 160
_DB_ACC_SIZE = 128
_DB_SLOT_SIZE = 128
_DB_HOST_CTX_SIZE = 64
_EVM_FRAME_SIZE = 304
_EVM_ENV_SIZE = 224
_EVM_HVT_SIZE = 128
_EVM_STATE_SIZE = 128
_EVM_HOST_SIZE = 160
_EVM_AE_SIZE = 128
_EVM_TXR_SIZE = 256
_EVM_TXO_SIZE = 384
_BEVM_SIZE = 192
_EVM_MAX_CODE_SIZE = 24576
_EVM_STACK_BYTES = 32768
_TXPOOL_SIZE = 32
_PTX_SIZE = 64
_RPC_REQ_SIZE = 64
_HTTP_REQ_SIZE = 80
_JW_SIZE = 24
_JW_LEN = 16

_ETH_BTAG_SIZE = 16
_ETH_CALL_SIZE = 128
_ETH_RCPT_SIZE = 480
_ETH_BLK_SIZE = 832
_ETHS_SIZE = 320

_ETHS_DB = 0
_ETHS_TXPOOL = 8
_ETHS_BLOCKS = 16
_ETHS_BLOCK_CAP = 24
_ETHS_BLOCK_LEN = 32
_ETHS_HEAD_IDX = 40
_ETHS_SAFE_IDX = 48
_ETHS_FIN_IDX = 56
_ETHS_RECEIPTS = 64
_ETHS_RCPT_CAP = 72
_ETHS_RCPT_LEN = 80
_ETHS_TX_HASHES = 88
_ETHS_TX_HASH_CAP = 96
_ETHS_TX_HASH_LEN = 104
_ETHS_CHAIN_ID = 112
_ETHS_PRIO_FEE = 120
_ETHS_SPEC_ID = 128
_ETHS_CALL_GAS_CAP = 136
_ETHS_EVM_STACK = 144
_ETHS_EVM_MEM = 152
_ETHS_EVM_MEM_CAP = 160
_ETHS_EVM_JUMPDEST = 168
_ETHS_EVM_RD = 176
_ETHS_EVM_RD_CAP = 184
_ETHS_SCRATCH = 192
_ETHS_SCRATCH_CAP = 200
_ETHS_BHASHES = 208
_ETHS_EVM_MAX_STEPS = 216
_ETHS_TX_ARENA = 224
_ETHS_TX_ARENA_CAP = 232
_ETHS_TX_ARENA_USED = 240
_ETHS_WORK_TX = 256
_ETHS_WORK_FRAME = 264
_ETHS_WORK_ENV = 272
_ETHS_WORK_HVT = 280
_ETHS_WORK_HCTX = 288
_ETHS_WORK_CALL = 296
_ETHS_BLOCK_EVM_ARENA = 304
_ETHS_LAST_OUT_LEN = 312

_BEVM_STATE = 0
_BEVM_HOST = 8
_BEVM_VT = 16
_BEVM_ENV = 24
_BEVM_ACCTS = 32
_BEVM_SLOTS = 48
_BEVM_TRANS = 64
_BEVM_JRN = 80
_BEVM_LOGS = 96
_BEVM_FRAME_ARENA = 112
_BEVM_CODE_ARENA = 128
_BEVM_LOG_RLP = 144
_BEVM_LOG_RLP_CAP = 152
_BEVM_LOG_DATA_BUF = 160

_EVM_ENV_GASLIMIT = 192
_EVM_ST_ACCTS_PTR = 0
_EVM_AE_CODE_PTR = 64
_EVM_AE_CODE_LEN = 72
_EVM_TXR_TX_TYPE = 0
_EVM_TXR_SPEC_ID = 8
_EVM_TXR_IS_CREATE = 16
_EVM_TXR_GAS_LIMIT = 152
_EVM_TXR_MAX_FEE = 160
_EVM_TXR_MAX_PRIO = 168
_EVM_TXR_DATA_PTR = 176
_EVM_TXR_DATA_LEN = 184
_EVM_TXR_OUT_PTR = 240
_EVM_TXR_OUT_CAP = 248
_EVM_TXO_STATUS = 0
_EVM_TXO_GAS_USED = 16
_EVM_TXO_OUT_LEN = 40
_EVM_TXO_CREATED_ADDR = 64

_DB_ACC_PTR = 0
_DB_ACC_CAP = 8
_DB_ACC_LEN = 16
_DB_SLOT_PTR = 24
_DB_SLOT_CAP = 32
_DB_SLOT_LEN = 40

_EVM_F_MEM_PTR = 16
_EVM_F_MEM_CAP = 32
_EVM_F_GAS_REM = 48
_EVM_F_OUT_OFF = 136
_EVM_F_OUT_LEN = 144
_EVM_F_STATUS = 192

_ETH_CALL_FLAGS = 0
_ETH_CALL_DATA_LEN = 24
_ETH_CALL_DATA_PTR = 32

_RPC_REQ_METHOD_OFF = 0
_RPC_REQ_METHOD_LEN = 8
_RPC_REQ_PARAMS_OFF = 16
_RPC_REQ_PARAMS_LEN = 24
_RPC_REQ_ID_OFF = 32
_RPC_REQ_ID_LEN = 40
_RPC_REQ_FLAGS = 48

_HTTP_REQ_METHOD = 0
_HTTP_REQ_BODY_OFF = 48
_HTTP_REQ_BODY_LEN = 56

_SRV_STR_LENS = {
    "mako_ethrpc_s_null": 4,
    "mako_ethrpc_s_client_str": 19,
    "mako_ethrpc_s_zero_qty": 5,
    "mako_ethrpc_s_empty_hex": 4,
    "mako_ethrpc_s_http_bad": 23,
    "mako_ethrpc_s_http_mna": 30,
}

# Fixed non-overlapping address windows for fast_interval disjointness.
_A_SRV = 0x1000_0000
_A_DB = 0x1100_0000
_A_POOL = 0x1200_0000
_A_BLKS = 0x1300_0000
_A_RCPTS = 0x1400_0000
_A_TXH = 0x1500_0000
_A_SCR = 0x1600_0000
_A_TXA = 0x1700_0000
_A_WTX = 0x1800_0000
_A_WFRM = 0x1900_0000
_A_WENV = 0x1A00_0000
_A_WHVT = 0x1B00_0000
_A_WHCT = 0x1C00_0000
_A_WCL = 0x1D00_0000
_A_EVST = 0x1E00_0000
_A_EVMM = 0x1F00_0000
_A_EVJD = 0x2000_0000
_A_EVRD = 0x2100_0000
_A_BHSH = 0x2200_0000
_A_PAR = 0x2300_0000
_A_OUT = 0x2400_0000
_A_TMP1 = 0x2500_0000
_A_TMP2 = 0x2600_0000
_A_TMP3 = 0x2700_0000
_A_TMP4 = 0x2800_0000
_A_ACCS = 0x2900_0000
_A_SLTS = 0x2A00_0000
_A_CODE = 0x2B00_0000
_A_DATA = 0x2C00_0000
_A_BEVM = 0x2D00_0000
_A_BST = 0x2E00_0000
_A_BHST = 0x2F00_0000
_A_BVT = 0x3000_0000
_A_BENV = 0x3100_0000
_A_BACT = 0x3200_0000
_A_BSLT = 0x3300_0000
_A_BTRN = 0x3400_0000
_A_BJRN = 0x3500_0000
_A_BLOG = 0x3600_0000
_A_BFRM = 0x3700_0000
_A_BCOD = 0x3800_0000
_A_BRLP = 0x3900_0000
_A_BLDB = 0x3A00_0000
_A_TXR = 0x3B00_0000


def _reg(name: str, base: int, size, writable: bool) -> MemRegion:
    sz = bv64(size) if isinstance(size, int) else size
    return MemRegion(name, bv64(base), sz, writable=writable)


def _add_rodata(st: SymState) -> None:
    base = 0x50000000
    off = 0
    for name, length in _SRV_STR_LENS.items():
        st.sym_addrs[name] = bv64(base + off)
        off += (length + 7) & ~7
    st.regions.append(MemRegion("srv_rodata", bv64(base), bv64(off), writable=False))


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    spans = [(stack_base, bv64(st.stack_limit))]
    for reg in st.regions:
        if (not writable) or reg.writable:
            spans.append((reg.base, reg.length))
    allowed = [
        z3.And(z3.UGE(addr, b), z3.ULE(size_bv, ln), z3.ULE(addr - b, ln - size_bv))
        for b, ln in spans
    ]
    cond = z3.Or(size_bv == bv64(0), z3.Or(*allowed))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"mem_{'write' if writable else 'read'}_{tag}", z3.Implies(pcond, cond)))


def _call_handler(
    st: SymState,
    target: str,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    """Compositional call summaries for all verified callees of server.S."""
    tag = f"{target}_{st.steps}"

    def _chk(addr, size, write):
        _check_slice(st, addr, size, write, obligations, f"{target}_0x{st.pc:x}_{len(obligations)}")

    if target == "mako_bytes_zero":
        dst, n = st.regs[0], st.regs[1]
        _chk(dst, n, True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_copy32":
        dst, src = st.regs[0], st.regs[1]
        _chk(src, bv64(32), False)
        _chk(dst, bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_copy20":
        dst, src = st.regs[0], st.regs[1]
        _chk(src, bv64(20), False)
        _chk(dst, bv64(20), True)
        clobber_caller_saved(st, tag)
        return

    if target in ("mako_http_copy_bytes", "mako_bytes_copy"):
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        _chk(src, n, False)
        _chk(dst, n, True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_exec_eng_copy_hdr_owned":
        dst_h, dst_e, src_h = st.regs[0], st.regs[1], st.regs[2]
        _chk(src_h, bv64(_HDR_SIZE), False)
        _chk(dst_h, bv64(_HDR_SIZE), True)
        _chk(dst_e, bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_b256_eq":
        _chk(st.regs[0], bv64(32), False)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"b256eq_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_db_find_account":
        db, addr = st.regs[0], st.regs[1]
        _chk(db, bv64(_DB_STATE_SIZE), False)
        _chk(addr, bv64(20), False)
        acc_len = load_le(st.mem, db + bv64(_DB_ACC_LEN), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"facc_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, acc_len)))
        st.regs[0] = rv
        return

    if target == "mako_db_empty_code_hash":
        dst = st.regs[0]
        _chk(dst, bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_find_slot_entry":
        base, n, addr, skey = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(addr, bv64(20), False)
        _chk(skey, bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fslt_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, n)))
        st.regs[0] = rv
        return

    if target in ("mako_u256_to_be", "mako_u256_from_be"):
        dst, src = st.regs[0], st.regs[1]
        _chk(src, bv64(32), False)
        _chk(dst, bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_get_code":
        db, chash, out_ptr = st.regs[0], st.regs[1], st.regs[2]
        _chk(db, bv64(_DB_STATE_SIZE), False)
        _chk(chash, bv64(32), False)
        _chk(out_ptr, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"gcod_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _ERR_NOT_FOUND, z3.ULE(rv, bv64(_EVM_MAX_CODE_SIZE)))
        )
        st.mem = st.mem.store(out_ptr, bv64(_A_CODE), 8)
        st.regs[0] = rv
        return

    if target == "mako_txpool_count_calldata_tokens":
        ptr, n = st.regs[0], st.regs[1]
        _chk(ptr, n, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"toks_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(4 * 1024 * 1024)))
        st.regs[0] = rv
        return

    if target == "mako_json_arr_init":
        buf, pos, blen, cur_out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(buf, blen, False)
        _chk(cur_out, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jarr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.mem = st.mem.store(cur_out, bv64(0), 8)
        st.regs[0] = rv
        return

    if target == "mako_json_arr_next":
        buf, blen, cur_io, off_o, len_o = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(buf, blen, False)
        _chk(cur_io, bv64(8), True)
        _chk(off_o, bv64(8), True)
        _chk(len_o, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jnx_{tag}", 64)
        eoff = z3.BitVec(f"eoff_{tag}", 64)
        elen = z3.BitVec(f"elen_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(1), rv == bv64(0), rv == _ERR_INVALID))
        st.path_conds.append(z3.ULE(eoff, blen))
        st.path_conds.append(z3.ULE(elen, blen - eoff))
        st.mem = st.mem.store(off_o, eoff, 8)
        st.mem = st.mem.store(len_o, elen, 8)
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_open":
        buf, blen, cur_out = st.regs[0], st.regs[1], st.regs[2]
        _chk(buf, blen, False)
        _chk(cur_out, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pop_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.mem = st.mem.store(cur_out, bv64(0), 8)
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_req":
        buf, blen, cur_io, off_o, len_o = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(buf, blen, False)
        _chk(cur_io, bv64(8), True)
        _chk(off_o, bv64(8), True)
        _chk(len_o, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"prq_{tag}", 64)
        eoff = z3.BitVec(f"poff_{tag}", 64)
        elen = z3.BitVec(f"plen_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.path_conds.append(z3.ULE(eoff, blen))
        st.path_conds.append(z3.ULE(elen, blen - eoff))
        st.mem = st.mem.store(off_o, eoff, 8)
        st.mem = st.mem.store(len_o, elen, 8)
        st.regs[0] = rv
        return

    if target in ("mako_exec_eng_parse_addr_q", "mako_ethrpc_parse_b256_q",
                  "mako_ethrpc_parse_u256_q", "mako_ethrpc_parse_block_tag"):
        src, slen, dst = st.regs[0], st.regs[1], st.regs[2]
        out_sz = 20 if target == "mako_exec_eng_parse_addr_q" else (
            _ETH_BTAG_SIZE if target == "mako_ethrpc_parse_block_tag" else 32
        )
        _chk(src, slen, False)
        _chk(dst, bv64(out_sz), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pqr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_call_obj":
        buf, blen, scr, scap, out = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(buf, blen, False)
        _chk(scr, scap, True)
        _chk(out, bv64(_ETH_CALL_SIZE), True)
        st.mem = st.mem.store(out + bv64(_ETH_CALL_DATA_PTR), scr, 8)
        dlen = z3.BitVec(f"pcod_{tag}", 64)
        st.path_conds.append(z3.ULE(dlen, scap))
        st.mem = st.mem.store(out + bv64(_ETH_CALL_DATA_LEN), dlen, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pcor_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_exec_eng_parse_hex_bytes_q":
        src, slen, dst, dcap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(src, slen, False)
        _chk(dst, dcap, True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"phbr_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _ERR_INVALID, rv == _ERR_BOUNDS, z3.ULE(rv, dcap))
        )
        st.regs[0] = rv
        return

    if target in ("mako_json_w_hex_u64", "mako_ethrpc_write_dec_str"):
        jw = st.regs[0]
        _chk(jw, bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwur_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_hex_u256":
        jw, val = st.regs[0], st.regs[1]
        _chk(jw, bv64(_JW_SIZE), True)
        _chk(val, bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwu2r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target in ("mako_json_w_raw", "mako_ethrpc_write_hex_bytes"):
        jw, ptr, n = st.regs[0], st.regs[1], st.regs[2]
        _chk(jw, bv64(_JW_SIZE), True)
        _chk(ptr, n, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwrr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_block":
        jw, blk, txh, cap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(jw, bv64(_JW_SIZE), True)
        _chk(blk, bv64(_ETH_BLK_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwbr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_receipt":
        jw, rcpt = st.regs[0], st.regs[1]
        _chk(jw, bv64(_JW_SIZE), True)
        _chk(rcpt, bv64(_ETH_RCPT_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwrcr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_get_head_blk":
        srv = st.regs[0]
        _chk(srv, bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ghb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(_A_BLKS)))
        st.regs[0] = rv
        return

    if target in ("mako_ethrpc_find_block_by_num", "mako_ethrpc_find_block_by_hash",
                  "mako_ethrpc_resolve_block_tag"):
        srv = st.regs[0]
        _chk(srv, bv64(_ETHS_SIZE), False)
        if target == "mako_ethrpc_find_block_by_hash":
            _chk(st.regs[1], bv64(32), False)
        elif target == "mako_ethrpc_resolve_block_tag":
            _chk(st.regs[1], bv64(_ETH_BTAG_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fbk_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(4))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_find_receipt":
        srv, h = st.regs[0], st.regs[1]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(h, bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"frc_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(4))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_read_acct":
        db, addr, no, bo, cho = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(db, bv64(_DB_STATE_SIZE), False)
        _chk(addr, bv64(20), False)
        _chk(no, bv64(8), True)
        _chk(bo, bv64(32), True)
        _chk(cho, bv64(32), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rar_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_read_slot_be":
        db, addr, sk, out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(db, bv64(_DB_STATE_SIZE), False)
        _chk(addr, bv64(20), False)
        _chk(sk, bv64(32), False)
        _chk(out, bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_calc_intrinsic":
        ptr, n = st.regs[0], st.regs[1]
        _chk(ptr, n, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"intr_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(rv, bv64(21000)), z3.ULE(rv, bv64(10_000_000))))
        st.regs[0] = rv
        return

    if target == "mako_evm_analyze_jumpdests":
        code, clen, jd, jcap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(code, clen, False)
        _chk(jd, jcap, True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ajdr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_build_evm_env":
        srv, call, env = st.regs[0], st.regs[1], st.regs[2]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(env, bv64(_EVM_ENV_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_host_init":
        ctx, db = st.regs[0], st.regs[1]
        _chk(ctx, bv64(_DB_HOST_CTX_SIZE), True)
        _chk(db, bv64(_DB_STATE_SIZE), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_host_fill_vtable":
        vt = st.regs[0]
        _chk(vt, bv64(_EVM_HVT_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_evm_frame_init":
        frm, stk, mem, mcap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(frm, bv64(_EVM_FRAME_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"finitr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_db_snapshot":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"snap_{tag}", 64)
        return

    if target == "mako_db_revert":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_resolve_call_code":
        db, call, ptr_out = st.regs[0], st.regs[1], st.regs[2]
        _chk(db, bv64(_DB_STATE_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(ptr_out, bv64(8), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rcc_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(_EVM_MAX_CODE_SIZE)))
        st.mem = st.mem.store(ptr_out, bv64(_A_CODE), 8)
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_setup_evm_frame":
        srv, call, code, clen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(code, clen, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"sef_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_evm_run":
        frm = st.regs[0]
        _chk(frm, bv64(_EVM_FRAME_SIZE), True)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"erunr_{tag}", 64)
        return

    if target == "mako_ethrpc_exec_call_once":
        srv, call, gl, gu_o, st_o = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(gu_o, bv64(8), True)
        _chk(st_o, bv64(8), True)
        st.mem = st.mem.store(gu_o, z3.BitVec(f"ecogu_{tag}", 64), 8)
        st.mem = st.mem.store(st_o, z3.BitVec(f"ecost_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ecor_{tag}", 64)
        st.path_conds.append(z3.Or(
            rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS, rv == _ERR_FULL,
        ))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_frame_out_slice":
        frm, po, lo = st.regs[0], st.regs[1], st.regs[2]
        _chk(frm, bv64(_EVM_FRAME_SIZE), False)
        _chk(po, bv64(8), True)
        _chk(lo, bv64(8), True)
        clobber_caller_saved(st, tag)
        ol = z3.BitVec(f"fosl_{tag}", 64)
        st.path_conds.append(z3.ULE(ol, bv64(4096)))
        st.mem = st.mem.store(po, bv64(_A_EVMM), 8)
        st.mem = st.mem.store(lo, ol, 8)
        return

    if target == "mako_evm_state_get_acct":
        stp, addr, io = st.regs[0], st.regs[1], st.regs[2]
        _chk(stp, bv64(_EVM_STATE_SIZE), False)
        _chk(addr, bv64(20), False)
        _chk(io, bv64(8), True)
        clobber_caller_saved(st, tag)
        idx = z3.BitVec(f"esga_i_{tag}", 64)
        st.path_conds.append(z3.ULT(idx, bv64(64)))
        st.mem = st.mem.store(io, idx, 8)
        rv = z3.BitVec(f"esga_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_NOT_FOUND))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_ae_code_slice":
        accts, idx, po, lo = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(accts + (idx << 7), bv64(_EVM_AE_SIZE), False)
        _chk(po, bv64(8), True)
        _chk(lo, bv64(8), True)
        clobber_caller_saved(st, tag)
        clen = z3.BitVec(f"aecs_l_{tag}", 64)
        st.path_conds.append(z3.ULE(clen, bv64(_EVM_MAX_CODE_SIZE)))
        st.mem = st.mem.store(po, bv64(_A_CODE), 8)
        st.mem = st.mem.store(lo, clen, 8)
        return

    if target == "mako_ethrpc_copy_created_code":
        stp, addr, op, oc = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(stp, bv64(_EVM_STATE_SIZE), False)
        _chk(addr, bv64(20), False)
        _chk(op, oc, True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ccc_r_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, oc))
        st.regs[0] = rv
        return

    if target in ("mako_evm_state_init", "mako_evm_state_bind_journal"):
        _chk(st.regs[0], bv64(_EVM_STATE_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_env_clamp_gas":
        _chk(st.regs[0], bv64(_EVM_ENV_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_evm_host_init":
        _chk(st.regs[0], bv64(_EVM_HOST_SIZE), True)
        _chk(st.regs[1], bv64(_EVM_HVT_SIZE), True)
        _chk(st.regs[2], bv64(_EVM_STATE_SIZE), False)
        _chk(st.regs[3], bv64(_EVM_ENV_SIZE), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_evm_host_bind_code_arena":
        _chk(st.regs[0], bv64(_EVM_HOST_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_evm_bridge_bind_log_hook":
        _chk(st.regs[0], bv64(_EVM_HOST_SIZE), True)
        _chk(st.regs[1], bv64(_EVM_HVT_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_bridge_init_host":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_ETH_CALL_SIZE), False)
        _chk(st.regs[2], bv64(_BEVM_SIZE), False)
        clobber_caller_saved(st, tag)
        return

    if target in ("mako_evm_bridge_import_accts", "mako_evm_bridge_import_slots"):
        _chk(st.regs[0], bv64(_EVM_STATE_SIZE), True)
        _chk(st.regs[1], bv64(_DB_STATE_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"bimp_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_FULL, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_bridge_out_buf":
        srv, ar, po, co = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(ar, bv64(_BEVM_SIZE), False)
        _chk(po, bv64(8), True)
        _chk(co, bv64(8), True)
        clobber_caller_saved(st, tag)
        st.mem = st.mem.store(po, bv64(_A_BRLP), 8)
        st.mem = st.mem.store(co, bv64(4096), 8)
        return

    if target == "mako_ethrpc_bridge_out_slice":
        srv, ar, po, lo = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(ar, bv64(_BEVM_SIZE), False)
        _chk(po, bv64(8), True)
        _chk(lo, bv64(8), True)
        clobber_caller_saved(st, tag)
        ol = z3.BitVec(f"bosl_{tag}", 64)
        st.path_conds.append(z3.ULE(ol, bv64(4096)))
        st.mem = st.mem.store(po, bv64(_A_BRLP), 8)
        st.mem = st.mem.store(lo, ol, 8)
        return

    if target == "mako_ethrpc_build_call_txr":
        srv, call, req = st.regs[0], st.regs[1], st.regs[5]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(req, bv64(_EVM_TXR_SIZE), True)
        clobber_caller_saved(st, tag)
        ic = z3.BitVec(f"bct_ic_{tag}", 64)
        st.path_conds.append(z3.Or(ic == bv64(0), ic == bv64(1)))
        st.mem = st.mem.store(req + bv64(_EVM_TXR_IS_CREATE), ic, 8)
        return

    if target == "mako_evm_exec_tx":
        host, req, res = st.regs[0], st.regs[1], st.regs[2]
        _chk(host, bv64(_EVM_HOST_SIZE), True)
        _chk(req, bv64(_EVM_TXR_SIZE), False)
        _chk(res, bv64(_EVM_TXO_SIZE), True)
        clobber_caller_saved(st, tag)
        st.mem = st.mem.store(res + bv64(_EVM_TXO_STATUS), z3.BitVec(f"etx_s_{tag}", 64), 8)
        st.mem = st.mem.store(res + bv64(_EVM_TXO_GAS_USED), z3.BitVec(f"etx_g_{tag}", 64), 8)
        ol = z3.BitVec(f"etx_ol_{tag}", 64)
        st.path_conds.append(z3.ULE(ol, bv64(4096)))
        st.mem = st.mem.store(res + bv64(_EVM_TXO_OUT_LEN), ol, 8)
        rv = z3.BitVec(f"etx_r_{tag}", 64)
        st.path_conds.append(z3.Or(
            rv == _OK, rv == _ERR_OOG, rv == _ERR_INVALID, rv == _ERR_BOUNDS, rv == _ERR_FULL,
        ))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_exec_call_evm":
        srv, ar, call, gu_o, st_o = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
        _chk(srv, bv64(_ETHS_SIZE), True)
        _chk(ar, bv64(_BEVM_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(gu_o, bv64(8), True)
        _chk(st_o, bv64(8), True)
        st.mem = st.mem.store(gu_o, z3.BitVec(f"ecegu_{tag}", 64), 8)
        st.mem = st.mem.store(st_o, z3.BitVec(f"ecest_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ecer_{tag}", 64)
        st.path_conds.append(z3.Or(
            rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS, rv == _ERR_FULL,
        ))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_bsearch_gas":
        srv, call, lo, hi, go = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(srv, bv64(_ETHS_SIZE), False)
        _chk(call, bv64(_ETH_CALL_SIZE), False)
        _chk(go, bv64(8), True)
        st.mem = st.mem.store(go, z3.BitVec(f"bsgo_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"bsgr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ETH_ERR_REVERT, rv == _RPC_ERR_INT))
        st.regs[0] = rv
        return

    if target == "mako_block_extract_recid":
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"recid_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_tx_signing_hash":
        dig, tx, fbuf, flen, rbuf, rlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        _chk(dig, bv64(32), True)
        _chk(tx, bv64(_TX_SIZE), False)
        _chk(fbuf, flen, True)
        _chk(rbuf, rlen, True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"sh_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_secp_ecrecover_raw":
        out, dig, r, s = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(out, bv64(20), True)
        _chk(dig, bv64(32), False)
        _chk(r, bv64(32), False)
        _chk(s, bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ecrr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_tx_decode":
        tx, raw, rlen = st.regs[0], st.regs[1], st.regs[2]
        _chk(tx, bv64(_TX_SIZE), True)
        _chk(raw, rlen, False)
        st.mem = st.mem.store(tx + bv64(264), raw, 8)
        in_len = z3.BitVec(f"txdin_{tag}", 64)
        st.path_conds.append(z3.ULE(in_len, rlen))
        st.mem = st.mem.store(tx + bv64(272), in_len, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"txdr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_txpool_validate_intrinsic_gas":
        ptr, n = st.regs[0], st.regs[1]
        _chk(ptr, n, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"vig_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_recover_tx_sender":
        tx, _, tbuf, tcap, out = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(tx, bv64(_TX_SIZE), False)
        _chk(tbuf, tcap, True)
        _chk(out, bv64(20), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rtsr_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS, rv == _ERR_CRYPTO)
        )
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_persist_raw_tx":
        srv, raw, rlen = st.regs[0], st.regs[1], st.regs[2]
        _chk(srv, bv64(_ETHS_SIZE), True)
        _chk(raw, rlen, False)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"prt_{tag}", 64)
        return

    if target == "mako_block_build_ptx":
        ptx, tx, snd = st.regs[0], st.regs[1], st.regs[2]
        _chk(ptx, bv64(_PTX_SIZE), True)
        _chk(tx, bv64(_TX_SIZE), False)
        _chk(snd, bv64(20), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_txpool_insert":
        pool, ptx = st.regs[0], st.regs[1]
        _chk(pool, bv64(_TXPOOL_SIZE), True)
        _chk(ptx, bv64(_PTX_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"tpi_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_FULL, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_admit_raw_tx":
        srv, raw, rlen, tbuf, tcap, h_o = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        _chk(srv, bv64(_ETHS_SIZE), True)
        _chk(raw, rlen, False)
        _chk(tbuf, tcap, True)
        _chk(h_o, bv64(32), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"artr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_FULL))
        st.regs[0] = rv
        return

    if target in (
        "mako_ethrpc_handle_chain_meta",
        "mako_ethrpc_handle_get_balance",
        "mako_ethrpc_handle_get_tx_count",
        "mako_ethrpc_handle_get_code",
        "mako_ethrpc_handle_get_storage_at",
        "mako_ethrpc_handle_get_block_by_num",
        "mako_ethrpc_handle_get_block_by_hash",
        "mako_ethrpc_handle_get_receipt",
        "mako_ethrpc_handle_call",
        "mako_ethrpc_handle_estimate_gas",
        "mako_ethrpc_handle_send_raw_tx",
        "mako_ethrpc_dispatch_lo",
        "mako_ethrpc_dispatch_hi",
        "mako_ethrpc_dispatch_ext",
    ):
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        if target == "mako_ethrpc_handle_chain_meta":
            jw = st.regs[2]
        elif target in (
            "mako_ethrpc_dispatch_lo",
            "mako_ethrpc_dispatch_hi",
            "mako_ethrpc_dispatch_ext",
        ):
            _chk(st.regs[2], st.regs[3], False)
            jw = st.regs[4]
        else:
            _chk(st.regs[1], st.regs[2], False)
            jw = st.regs[3]
        _chk(jw, bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hdlr_{tag}", 64)
        if target == "mako_ethrpc_dispatch_ext":
            st.path_conds.append(z3.Or(
                rv == _OK, rv == _RPC_ERR_INVP, rv == _RPC_ERR_INT,
                rv == bv64(-32001), rv == bv64(-32005), rv == _ERR_BOUNDS,
            ))
        else:
            st.path_conds.append(z3.Or(
                rv == _OK, rv == _RPC_ERR_INVP, rv == _ETH_ERR_REVERT, rv == _ERR_BOUNDS,
            ))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_dispatch":
        _chk(st.regs[0], bv64(_ETHS_SIZE), True)
        _chk(st.regs[2], st.regs[3], False)
        _chk(st.regs[4], bv64(_RPC_REQ_SIZE), False)
        _chk(st.regs[5], bv64(_JW_SIZE), True)
        wlen = z3.BitVec(f"dspl_{tag}", 64)
        st.path_conds.append(z3.ULE(wlen, bv64(4096)))
        st.mem = st.mem.store(st.regs[5] + bv64(_JW_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dspr_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _OK, rv == _RPC_ERR_MNF, rv == _RPC_ERR_INVP, rv == _ETH_ERR_REVERT)
        )
        st.regs[0] = rv
        return

    if target == "mako_json_w_init":
        jw, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        _chk(jw, bv64(_JW_SIZE), True)
        st.mem = st.mem.store(jw, buf, 8)
        st.mem = st.mem.store(jw + bv64(8), cap, 8)
        st.mem = st.mem.store(jw + bv64(16), bv64(0), 8)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_rpc_parse_req":
        buf, _, blen, req = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(buf, blen, False)
        _chk(req, bv64(_RPC_REQ_SIZE), True)
        mo, ml = z3.BitVec(f"mo_{tag}", 64), z3.BitVec(f"ml_{tag}", 64)
        po, pl = z3.BitVec(f"po_{tag}", 64), z3.BitVec(f"pl_{tag}", 64)
        io, il = z3.BitVec(f"io_{tag}", 64), z3.BitVec(f"il_{tag}", 64)
        st.path_conds.append(z3.ULE(mo, blen))
        st.path_conds.append(z3.ULE(ml, blen - mo))
        st.path_conds.append(z3.ULE(po, blen))
        st.path_conds.append(z3.ULE(pl, blen - po))
        st.path_conds.append(z3.ULE(io, blen))
        st.path_conds.append(z3.ULE(il, blen - io))
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_OFF), mo, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_LEN), ml, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_PARAMS_OFF), po, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_PARAMS_LEN), pl, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_OFF), io, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_LEN), il, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rprr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == bv64(-32700), rv == bv64(-32600)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_route_method":
        _chk(st.regs[0], st.regs[1], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rtm_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(28)))
        st.regs[0] = rv
        return

    if target in ("mako_rpc_write_result", "mako_rpc_write_error"):
        jw, idp, idl = st.regs[0], st.regs[1], st.regs[2]
        _chk(jw, bv64(_JW_SIZE), True)
        if target == "mako_rpc_write_result":
            _chk(st.regs[3], st.regs[4], False)
        wlen = z3.BitVec(f"rwl_{tag}", 64)
        st.path_conds.append(z3.ULE(wlen, bv64(4096)))
        st.mem = st.mem.store(jw + bv64(_JW_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rwr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_rpc_is_batch":
        _chk(st.regs[0], st.regs[1], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"isb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == bv64(-32700)))
        st.regs[0] = rv
        return

    if target in ("mako_ethrpc_handle_one", "mako_ethrpc_handle_batch"):
        _chk(st.regs[0], bv64(_ETHS_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        _chk(st.regs[3], bv64(_JW_SIZE), True)
        _chk(st.regs[4], st.regs[5], True)
        wlen = z3.BitVec(f"hbl_{tag}", 64)
        st.path_conds.append(z3.ULE(wlen, bv64(4096)))
        st.mem = st.mem.store(st.regs[3] + bv64(_JW_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hbr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_http_parse_request":
        buf, blen, hreq = st.regs[0], st.regs[1], st.regs[2]
        _chk(buf, blen, False)
        _chk(hreq, bv64(_HTTP_REQ_SIZE), True)
        bo, bl = z3.BitVec(f"hbo_{tag}", 64), z3.BitVec(f"hbl_{tag}", 64)
        st.path_conds.append(z3.ULE(bo, blen))
        st.path_conds.append(z3.ULE(bl, blen - bo))
        st.mem = st.mem.store(hreq + bv64(_HTTP_REQ_BODY_OFF), bo, 8)
        st.mem = st.mem.store(hreq + bv64(_HTTP_REQ_BODY_LEN), bl, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hprr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_NOT_FOUND, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_handle_rpc":
        srv, rbuf, rlen, resp, rcap, tmp, tcap = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _chk(srv, bv64(_ETHS_SIZE), True)
        _chk(rbuf, rlen, False)
        _chk(resp, rcap, True)
        _chk(tmp, tcap, True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hrpr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_BOUNDS, z3.ULE(rv, rcap)))
        st.regs[0] = rv
        return

    if target == "mako_http_write_response":
        out, cap, _, body, blen = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _chk(out, cap, True)
        _chk(body, blen, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hwrr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_BOUNDS, z3.ULE(rv, cap)))
        st.regs[0] = rv
        return

    raise NotImplementedError(f"unmodeled callee {target}")


# ============================================================================
# Group A: Server Init, Arena Binding, & Block/Receipt Storage (1..8)
# ============================================================================

def _setup_init(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regions.extend([_reg("srv", _A_SRV, _ETHS_SIZE, True)])


def _post_init(e: SymState, ret: SymState):
    cid = z3.If(e.regs[3] == bv64(0), bv64(8453), e.regs[3])
    return z3.And(
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_DB), 8) == e.regs[1],
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_TXPOOL), 8) == e.regs[2],
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_CHAIN_ID), 8) == cid,
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_PRIO_FEE), 8) == bv64(1_000_000),
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_CALL_GAS_CAP), 8) == bv64(30_000_000),
        load_le(ret.mem, e.regs[0] + bv64(_ETHS_EVM_MAX_STEPS), 8) == bv64(65536),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_server_init",
    setup=_setup_init,
    postcond=_post_init,
    call_handler=_call_handler,
))


def _spec_simple_setter(name: str, checks_fn):
    def _setup(st: SymState):
        st.regs[0] = bv64(_A_SRV)
        st.regions.extend([_reg("srv", _A_SRV, _ETHS_SIZE, True)])

    register_spec(ProofSpec(name=name, setup=_setup, postcond=checks_fn))

_spec_simple_setter(
    "mako_ethrpc_bind_block_evm",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_BLOCK_EVM_ARENA), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_LAST_OUT_LEN), 8) == bv64(0),
    ),
)


_spec_simple_setter(
    "mako_ethrpc_bind_store",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_BLOCKS), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_BLOCK_CAP), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_BLOCK_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_ETHS_RECEIPTS), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_RCPT_CAP), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_TX_HASHES), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_TX_HASH_CAP), 8) == e.regs[6],
    ),
)

_spec_simple_setter(
    "mako_ethrpc_bind_evm_arena",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_STACK), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_MEM), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_MEM_CAP), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_JUMPDEST), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_RD), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_EVM_RD_CAP), 8) == e.regs[6],
    ),
)

_spec_simple_setter(
    "mako_ethrpc_bind_work",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_SCRATCH), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_SCRATCH_CAP), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_TX), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_FRAME), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_ENV), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_HVT), 8) == e.regs[6],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_HCTX), 8) == e.regs[7],
    ),
)

_spec_simple_setter(
    "mako_ethrpc_bind_extra",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_WORK_CALL), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_TX_ARENA), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_TX_ARENA_CAP), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_TX_ARENA_USED), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_ETHS_BHASHES), 8) == e.regs[4],
    ),
)

_spec_simple_setter(
    "mako_ethrpc_set_tags",
    lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_ETHS_HEAD_IDX), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_SAFE_IDX), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_ETHS_FIN_IDX), 8) == e.regs[3],
    ),
)


def _setup_store_block(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    st.regs[3] = bv64(_A_TMP3)
    bcap = z3.BitVec("sb_bcap", 64)
    blen = z3.BitVec("sb_blen", 64)
    tcap = z3.BitVec("sb_tcap", 64)
    tlen = z3.BitVec("sb_tlen", 64)
    st.path_conds.extend([
        z3.ULE(bcap, bv64(16)),
        z3.ULE(blen, bcap),
        z3.ULE(tcap, bv64(64)),
        z3.ULE(tlen, tcap),
        z3.ULE(st.regs[4], bv64(64)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bv64(_A_BLKS), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_CAP), bcap, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_LEN), blen, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_HASHES), bv64(_A_TXH), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_HASH_CAP), tcap, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_HASH_LEN), tlen, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("hdr", _A_TMP1, _HDR_SIZE, False),
        _reg("hash", _A_TMP2, 32, False),
        _reg("in_txh", _A_TMP3, 64 * 32, False),
        _reg("blocks", _A_BLKS, 16 * _ETH_BLK_SIZE, True),
        _reg("tx_hashes", _A_TXH, 64 * 32, True),
    ])


def _post_store_block(e: SymState, ret: SymState):
    blen = load_le(e.mem, e.regs[0] + bv64(_ETHS_BLOCK_LEN), 8)
    bcap = load_le(e.mem, e.regs[0] + bv64(_ETHS_BLOCK_CAP), 8)
    return z3.If(
        z3.UGE(blen, bcap),
        ret.regs[0] == _ERR_FULL,
        z3.And(
            ret.regs[0] == blen,
            load_le(ret.mem, e.regs[0] + bv64(_ETHS_BLOCK_LEN), 8) == blen + bv64(1),
            load_le(ret.mem, e.regs[0] + bv64(_ETHS_HEAD_IDX), 8) == blen,
        ),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_store_block",
    setup=_setup_store_block,
    postcond=_post_store_block,
    call_handler=_call_handler,
))


def _setup_store_rcpt(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    rcap = z3.BitVec("sr_cap", 64)
    rlen = z3.BitVec("sr_len", 64)
    st.path_conds.extend([z3.ULE(rcap, bv64(16)), z3.ULE(rlen, rcap)])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RECEIPTS), bv64(_A_RCPTS), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RCPT_CAP), rcap, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RCPT_LEN), rlen, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("rcpt_in", _A_TMP1, _ETH_RCPT_SIZE, False),
        _reg("rcpts", _A_RCPTS, 16 * _ETH_RCPT_SIZE, True),
    ])


def _post_store_rcpt(e: SymState, ret: SymState):
    rlen = load_le(e.mem, e.regs[0] + bv64(_ETHS_RCPT_LEN), 8)
    rcap = load_le(e.mem, e.regs[0] + bv64(_ETHS_RCPT_CAP), 8)
    return z3.If(
        z3.UGE(rlen, rcap),
        ret.regs[0] == _ERR_FULL,
        z3.And(
            ret.regs[0] == rlen,
            load_le(ret.mem, e.regs[0] + bv64(_ETHS_RCPT_LEN), 8) == rlen + bv64(1),
        ),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_store_receipt",
    setup=_setup_store_rcpt,
    postcond=_post_store_rcpt,
    call_handler=_call_handler,
))


# ============================================================================
# Group B: Block & Receipt Lookup Helpers (9..13)
# ============================================================================

def _setup_get_head_blk(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    bptr = z3.BitVec("ghb_p", 64)
    bcap = z3.BitVec("ghb_c", 64)
    st.path_conds.extend([
        z3.Or(bptr == bv64(0), bptr == bv64(_A_BLKS)),
        z3.ULE(bcap, bv64(16)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_CAP), bcap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("blocks", _A_BLKS, 16 * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_get_head_blk",
    setup=_setup_get_head_blk,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(
            z3.UGE(r.regs[0], bv64(_A_BLKS)),
            z3.ULT(r.regs[0], bv64(_A_BLKS + 16 * _ETH_BLK_SIZE)),
        ),
    ),
))


def _setup_find_blk_num(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    bptr = z3.BitVec("fbn_p", 64)
    bcap = z3.BitVec("fbn_c", 64)
    st.path_conds.extend([
        z3.Or(bptr == bv64(0), bptr == bv64(_A_BLKS)),
        z3.ULE(bcap, bv64(256)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_CAP), bcap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("blocks", _A_BLKS, 256 * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_find_block_by_num",
    setup=_setup_find_blk_num,
    loops=[LoopInvariant(
        label=".Lfbn_loop",
        invariant=lambda e, s: z3.And(
            s.regs[2] == bv64(_A_BLKS),
            s.regs[7] == bv64(_ETH_BLK_SIZE),
            z3.ULE(s.regs[4], bv64(256)),
            z3.ULE(s.regs[6], s.regs[4]),
        ),
        variant=lambda e, s: s.regs[4] - s.regs[6],
        havoc_regs=(2, 3, 4, 5, 6, 7, 8, 9, 10),
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_NOT_FOUND, z3.ULT(r.regs[0], bv64(256))),
))


def _setup_find_blk_hash(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    bptr = z3.BitVec("fbh_p", 64)
    bcap = z3.BitVec("fbh_c", 64)
    st.path_conds.extend([
        z3.Or(bptr == bv64(0), bptr == bv64(_A_BLKS)),
        z3.ULE(bcap, bv64(256)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_CAP), bcap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("hash", _A_TMP1, 32, False),
        _reg("blocks", _A_BLKS, 256 * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_find_block_by_hash",
    setup=_setup_find_blk_hash,
    loops=[LoopInvariant(
        label=".Lfbh_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_BLKS),
            s.regs[21] == bv64(_A_TMP1),
            s.regs[23] == bv64(_ETH_BLK_SIZE),
            z3.ULE(s.regs[20], bv64(256)),
            z3.ULE(s.regs[22], s.regs[20]),
            s.sp == e.sp - bv64(64),
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[23],
        ),
        variant=lambda e, s: s.regs[20] - s.regs[22],
        havoc_regs=tuple(range(0, 24)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_NOT_FOUND, z3.ULT(r.regs[0], bv64(256))),
    call_handler=_call_handler,
))


def _setup_resolve_tag(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    bptr = z3.BitVec("rbt_p", 64)
    bcap = z3.BitVec("rbt_c", 64)
    st.path_conds.extend([
        z3.Or(bptr == bv64(0), bptr == bv64(_A_BLKS)),
        z3.ULE(bcap, bv64(16)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_CAP), bcap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("tag", _A_TMP1, _ETH_BTAG_SIZE, False),
        _reg("blocks", _A_BLKS, 16 * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_resolve_block_tag",
    setup=_setup_resolve_tag,
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_NOT_FOUND, z3.ULT(r.regs[0], bv64(16))),
    call_handler=_call_handler,
))


def _setup_find_rcpt(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    rptr = z3.BitVec("fr_p", 64)
    rcap = z3.BitVec("fr_c", 64)
    st.path_conds.extend([
        z3.Or(rptr == bv64(0), rptr == bv64(_A_RCPTS)),
        z3.ULE(rcap, bv64(1024)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RECEIPTS), rptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RCPT_CAP), rcap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("tx_hash", _A_TMP1, 32, False),
        _reg("rcpts", _A_RCPTS, 1024 * _ETH_RCPT_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_find_receipt",
    setup=_setup_find_rcpt,
    loops=[LoopInvariant(
        label=".Lfr_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_RCPTS),
            s.regs[21] == bv64(_A_TMP1),
            s.regs[23] == bv64(_ETH_RCPT_SIZE),
            z3.ULE(s.regs[20], bv64(1024)),
            z3.ULE(s.regs[22], s.regs[20]),
            s.sp == e.sp - bv64(64),
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[23],
        ),
        variant=lambda e, s: s.regs[20] - s.regs[22],
        havoc_regs=tuple(range(0, 24)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_NOT_FOUND, z3.ULT(r.regs[0], bv64(1024))),
    call_handler=_call_handler,
))


# ============================================================================
# Group C: StateDB Read Helpers, Intrinsic Gas, Params Helpers (14..18)
# ============================================================================

def _setup_read_acct(st: SymState):
    st.regs[0] = bv64(_A_DB)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    st.regs[3] = bv64(_A_TMP3)
    st.regs[4] = bv64(_A_TMP4)
    alen = z3.BitVec("ra_len", 64)
    st.path_conds.append(z3.ULE(alen, bv64(64)))
    st.mem = st.mem.store(bv64(_A_DB + _DB_ACC_PTR), bv64(_A_ACCS), 8)
    st.mem = st.mem.store(bv64(_A_DB + _DB_ACC_LEN), alen, 8)
    st.regions.extend([
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("addr", _A_TMP1, 20, False),
        _reg("nonce_o", _A_TMP2, 8, True),
        _reg("bal_o", _A_TMP3, 32, True),
        _reg("chash_o", _A_TMP4, 32, True),
        _reg("accs", _A_ACCS, 64 * _DB_ACC_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_read_acct",
    setup=_setup_read_acct,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    call_handler=_call_handler,
))


def _setup_read_slot_be(st: SymState):
    st.regs[0] = bv64(_A_DB)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    st.regs[3] = bv64(_A_TMP3)
    sptr = z3.BitVec("rs_p", 64)
    slen = z3.BitVec("rs_l", 64)
    st.path_conds.extend([
        z3.Or(sptr == bv64(0), sptr == bv64(_A_SLTS)),
        z3.ULE(slen, bv64(64)),
    ])
    st.mem = st.mem.store(bv64(_A_DB + _DB_SLOT_PTR), sptr, 8)
    st.mem = st.mem.store(bv64(_A_DB + _DB_SLOT_LEN), slen, 8)
    st.regions.extend([
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("addr", _A_TMP1, 20, False),
        _reg("skey", _A_TMP2, 32, False),
        _reg("out", _A_TMP3, 32, True),
        _reg("slots", _A_SLTS, 64 * _DB_SLOT_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_read_slot_be",
    setup=_setup_read_slot_be,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_calc_intrinsic(st: SymState):
    st.regs[0] = bv64(_A_DATA)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(65536)))
    st.regions.extend([_reg("data", _A_DATA, st.regs[1], False)])


register_spec(ProofSpec(
    name="mako_ethrpc_calc_intrinsic",
    setup=_setup_calc_intrinsic,
    postcond=lambda e, r: z3.UGE(r.regs[0], bv64(21000)),
    call_handler=_call_handler,
))


def _setup_param_open(st: SymState):
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regions.extend([_reg("params", _A_PAR, st.regs[1], False), _reg("cur", _A_TMP1, 8, True)])


register_spec(ProofSpec(
    name="mako_ethrpc_param_open",
    setup=_setup_param_open,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP),
    call_handler=_call_handler,
))


def _setup_param_req(st: SymState):
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regs[4] = bv64(_A_TMP3)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regions.extend([
        _reg("params", _A_PAR, st.regs[1], False),
        _reg("cur", _A_TMP1, 8, True),
        _reg("off", _A_TMP2, 8, True),
        _reg("len", _A_TMP3, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_param_req",
    setup=_setup_param_req,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP),
    call_handler=_call_handler,
))


# ============================================================================
# Group D & E & F: Scalar, State Read, Block & Receipt Handlers (19..26)
# ============================================================================

def _setup_chain_meta(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_OUT)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("head_blk", _A_BLKS, _ETH_BLK_SIZE, False),
    ])
    _add_rodata(st)


register_spec(ProofSpec(
    name="mako_ethrpc_handle_chain_meta",
    setup=_setup_chain_meta,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_state_handler(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), bv64(_A_DB), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("code", _A_CODE, _EVM_MAX_CODE_SIZE, False),
    ])
    _add_rodata(st)


for _hname in (
    "mako_ethrpc_handle_get_balance",
    "mako_ethrpc_handle_get_tx_count",
    "mako_ethrpc_handle_get_code",
    "mako_ethrpc_handle_get_storage_at",
):
    register_spec(ProofSpec(
        name=_hname,
        setup=_setup_state_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _ERR_BOUNDS
        ),
        call_handler=_call_handler,
    ))


def _setup_blk_rcpt_handler(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bv64(_A_BLKS), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RECEIPTS), bv64(_A_RCPTS), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_HASHES), bv64(_A_TXH), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("blocks", _A_BLKS, 4 * _ETH_BLK_SIZE, False),
        _reg("rcpts", _A_RCPTS, 4 * _ETH_RCPT_SIZE, False),
    ])
    _add_rodata(st)


for _hname in (
    "mako_ethrpc_handle_get_block_by_num",
    "mako_ethrpc_handle_get_block_by_hash",
    "mako_ethrpc_handle_get_receipt",
):
    register_spec(ProofSpec(
        name=_hname,
        setup=_setup_blk_rcpt_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _ERR_BOUNDS
        ),
        call_handler=_call_handler,
    ))


# ============================================================================
# Group G: EVM Simulation & Raw Tx Admission (27..35)
# ============================================================================

def _setup_build_env(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[2] = bv64(_A_WENV)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("env", _A_WENV, _EVM_ENV_SIZE, True),
        _reg("head_blk", _A_BLKS, _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_build_evm_env",
    setup=_setup_build_env,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_evm_frame(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[2] = bv64(_A_CODE)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_EVM_MAX_CODE_SIZE)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), bv64(_A_DB), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_STACK), bv64(_A_EVST), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_MEM), bv64(_A_EVMM), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_MEM_CAP), bv64(4096), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_JUMPDEST), bv64(_A_EVJD), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_RD), bv64(_A_EVRD), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EVM_RD_CAP), bv64(1024), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_FRAME), bv64(_A_WFRM), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_ENV), bv64(_A_WENV), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_HVT), bv64(_A_WHVT), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_HCTX), bv64(_A_WHCT), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("code", _A_CODE, st.regs[3], False),
        _reg("jd", _A_EVJD, _EVM_MAX_CODE_SIZE, True),
        _reg("frame", _A_WFRM, _EVM_FRAME_SIZE, True),
        _reg("env", _A_WENV, _EVM_ENV_SIZE, True),
        _reg("hvt", _A_WHVT, _EVM_HVT_SIZE, True),
        _reg("hctx", _A_WHCT, _DB_HOST_CTX_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_setup_evm_frame",
    setup=_setup_evm_frame,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS, r.regs[0] == _ERR_INVALID
    ),
    call_handler=_call_handler,
))


def _setup_resolve_call_code(st: SymState):
    st.regs[0] = bv64(_A_DB)
    st.regs[1] = bv64(_A_WCL)
    st.regs[2] = bv64(_A_TMP1)
    st.regions.extend([
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("out", _A_TMP1, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_resolve_call_code",
    setup=_setup_resolve_call_code,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_EVM_MAX_CODE_SIZE)),
    call_handler=_call_handler,
))

def _setup_env_clamp_gas(st: SymState):
    st.regs[0] = bv64(_A_WENV)
    st.regions.extend([_reg("env", _A_WENV, _EVM_ENV_SIZE, True)])

def _post_env_clamp_gas(e: SymState, r: SymState):
    old_g = load_le(e.mem, e.regs[0] + bv64(_EVM_ENV_GASLIMIT), 8)
    want = z3.If(z3.ULT(old_g, e.regs[1]), e.regs[1], old_g)
    return load_le(r.mem, e.regs[0] + bv64(_EVM_ENV_GASLIMIT), 8) == want

register_spec(ProofSpec(
    name="mako_ethrpc_env_clamp_gas",
    setup=_setup_env_clamp_gas,
    postcond=_post_env_clamp_gas,
))

def _setup_bridge_out_buf(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_BEVM)
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("bevm", _A_BEVM, _BEVM_SIZE, False),
        _reg("po", _A_TMP1, 8, True),
        _reg("co", _A_TMP2, 8, True),
    ])

def _post_bridge_out_buf(e: SymState, r: SymState):
    rdp = load_le(e.mem, e.regs[0] + bv64(_ETHS_EVM_RD), 8)
    rdc = load_le(e.mem, e.regs[0] + bv64(_ETHS_EVM_RD_CAP), 8)
    rlp = load_le(e.mem, e.regs[1] + bv64(_BEVM_LOG_RLP), 8)
    rlc = load_le(e.mem, e.regs[1] + bv64(_BEVM_LOG_RLP_CAP), 8)
    wp = z3.If(rdp != bv64(0), rdp, rlp)
    wc = z3.If(rdp != bv64(0), rdc, rlc)
    return z3.And(load_le(r.mem, e.regs[2], 8) == wp, load_le(r.mem, e.regs[3], 8) == wc)

register_spec(ProofSpec(
    name="mako_ethrpc_bridge_out_buf",
    setup=_setup_bridge_out_buf,
    postcond=_post_bridge_out_buf,
))

def _post_bridge_out_slice(e: SymState, r: SymState):
    rdp = load_le(e.mem, e.regs[0] + bv64(_ETHS_EVM_RD), 8)
    rdc = load_le(e.mem, e.regs[0] + bv64(_ETHS_EVM_RD_CAP), 8)
    rlp = load_le(e.mem, e.regs[1] + bv64(_BEVM_LOG_RLP), 8)
    rlc = load_le(e.mem, e.regs[1] + bv64(_BEVM_LOG_RLP_CAP), 8)
    bp = z3.If(rdp != bv64(0), rdp, rlp)
    bc = z3.If(rdp != bv64(0), rdc, rlc)
    olen = load_le(e.mem, e.regs[0] + bv64(_ETHS_LAST_OUT_LEN), 8)
    clamped = z3.If(z3.UGT(olen, bc), bc, olen)
    ok = z3.And(bp != bv64(0), olen != bv64(0))
    return z3.If(
        ok,
        z3.And(load_le(r.mem, e.regs[2], 8) == bp, load_le(r.mem, e.regs[3], 8) == clamped),
        z3.And(load_le(r.mem, e.regs[2], 8) == bv64(0), load_le(r.mem, e.regs[3], 8) == bv64(0)),
    )

register_spec(ProofSpec(
    name="mako_ethrpc_bridge_out_slice",
    setup=_setup_bridge_out_buf,
    postcond=_post_bridge_out_slice,
))

def _setup_ae_code_slice(st: SymState):
    st.regs[0] = bv64(_A_BACT)
    st.path_conds.append(z3.ULT(st.regs[1], bv64(64)))
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regions.extend([
        _reg("accts", _A_BACT, 64 * _EVM_AE_SIZE, False),
        _reg("po", _A_TMP1, 8, True),
        _reg("lo", _A_TMP2, 8, True),
    ])

def _post_ae_code_slice(e: SymState, r: SymState):
    ent = e.regs[0] + (e.regs[1] << 7)
    return z3.And(
        load_le(r.mem, e.regs[2], 8) == load_le(e.mem, ent + bv64(_EVM_AE_CODE_PTR), 8),
        load_le(r.mem, e.regs[3], 8) == load_le(e.mem, ent + bv64(_EVM_AE_CODE_LEN), 8),
    )

register_spec(ProofSpec(
    name="mako_ethrpc_ae_code_slice",
    setup=_setup_ae_code_slice,
    postcond=_post_ae_code_slice,
))

def _setup_copy_created_code(st: SymState):
    st.regs[0] = bv64(_A_BST)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_BRLP)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(8192)))
    st.mem = st.mem.store(bv64(_A_BST + _EVM_ST_ACCTS_PTR), bv64(_A_BACT), 8)
    st.regions.extend([
        _reg("st", _A_BST, _EVM_STATE_SIZE, False),
        _reg("addr", _A_TMP1, 20, False),
        _reg("accts", _A_BACT, 64 * _EVM_AE_SIZE, False),
        _reg("code", _A_CODE, _EVM_MAX_CODE_SIZE, False),
        _reg("out", _A_BRLP, st.regs[3], True),
    ])

register_spec(ProofSpec(
    name="mako_ethrpc_copy_created_code",
    setup=_setup_copy_created_code,
    postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[3]),
    call_handler=_call_handler,
))

def _setup_build_call_txr(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[5] = bv64(_A_TXR)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("req", _A_TXR, _EVM_TXR_SIZE, True),
    ])

def _post_build_call_txr(e: SymState, r: SymState):
    flags = load_le(e.mem, e.regs[1] + bv64(_ETH_CALL_FLAGS), 8)
    is_create = z3.LShR(flags, 1) & bv64(1) ^ bv64(1)
    return z3.And(
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_TX_TYPE), 8) == bv64(0x7E),
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_SPEC_ID), 8)
        == load_le(e.mem, e.regs[0] + bv64(_ETHS_SPEC_ID), 8),
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_IS_CREATE), 8) == is_create,
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_GAS_LIMIT), 8) == e.regs[2],
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_OUT_PTR), 8) == e.regs[3],
        load_le(r.mem, e.regs[5] + bv64(_EVM_TXR_OUT_CAP), 8) == e.regs[4],
    )

register_spec(ProofSpec(
    name="mako_ethrpc_build_call_txr",
    setup=_setup_build_call_txr,
    postcond=_post_build_call_txr,
    call_handler=_call_handler,
))

def _setup_bridge_init_host(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[2] = bv64(_A_BEVM)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_STATE), bv64(_A_BST), 8)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_HOST), bv64(_A_BHST), 8)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_VT), bv64(_A_BVT), 8)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_ENV), bv64(_A_BENV), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("bevm", _A_BEVM, _BEVM_SIZE, False),
        _reg("bst", _A_BST, _EVM_STATE_SIZE, True),
        _reg("bhst", _A_BHST, _EVM_HOST_SIZE, True),
        _reg("bvt", _A_BVT, _EVM_HVT_SIZE, True),
        _reg("benv", _A_BENV, _EVM_ENV_SIZE, True),
    ])

register_spec(ProofSpec(
    name="mako_ethrpc_bridge_init_host",
    setup=_setup_bridge_init_host,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))

def _setup_exec_call_evm(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_BEVM)
    st.regs[2] = bv64(_A_WCL)
    st.regs[4] = bv64(_A_TMP1)
    st.regs[5] = bv64(_A_TMP2)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), bv64(_A_DB), 8)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_STATE), bv64(_A_BST), 8)
    st.mem = st.mem.store(bv64(_A_BEVM + _BEVM_HOST), bv64(_A_BHST), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("bevm", _A_BEVM, _BEVM_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("bst", _A_BST, _EVM_STATE_SIZE, True),
        _reg("bhst", _A_BHST, _EVM_HOST_SIZE, True),
        _reg("brlp", _A_BRLP, 4096, True),
        _reg("gu", _A_TMP1, 8, True),
        _reg("st", _A_TMP2, 8, True),
    ])

register_spec(ProofSpec(
    name="mako_ethrpc_exec_call_evm",
    setup=_setup_exec_call_evm,
    stack_limit=1024,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS,
        r.regs[0] == _ERR_INVALID, r.regs[0] == _ERR_FULL,
    ),
    call_handler=_call_handler,
))


def _setup_exec_call_once(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[3] = bv64(_A_TMP1)
    st.regs[4] = bv64(_A_TMP2)
    dlen = z3.BitVec("eco_dl", 64)
    bevm = z3.BitVec("eco_bevm", 64)
    st.path_conds.append(z3.ULE(dlen, bv64(4096)))
    st.path_conds.append(z3.Or(bevm == bv64(0), bevm == bv64(_A_BEVM)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), bv64(_A_DB), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_FRAME), bv64(_A_WFRM), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_EVM_ARENA), bevm, 8)
    st.mem = st.mem.store(bv64(_A_WCL + _ETH_CALL_DATA_PTR), bv64(_A_DATA), 8)
    st.mem = st.mem.store(bv64(_A_WCL + _ETH_CALL_DATA_LEN), dlen, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("bevm", _A_BEVM, _BEVM_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, True),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("data", _A_DATA, dlen, False),
        _reg("code", _A_CODE, _EVM_MAX_CODE_SIZE, False),
        _reg("frame", _A_WFRM, _EVM_FRAME_SIZE, True),
        _reg("gu", _A_TMP1, 8, True),
        _reg("st", _A_TMP2, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_exec_call_once",
    setup=_setup_exec_call_once,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS,
        r.regs[0] == _ERR_INVALID, r.regs[0] == _ERR_FULL,
    ),
    call_handler=_call_handler,
))


def _setup_frame_out_slice(st: SymState):
    st.regs[0] = bv64(_A_WFRM)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    st.regions.extend([
        _reg("frame", _A_WFRM, _EVM_FRAME_SIZE, False),
        _reg("po", _A_TMP1, 8, True),
        _reg("lo", _A_TMP2, 8, True),
    ])


def _post_frame_out_slice(e: SymState, r: SymState):
    mptr = load_le(e.mem, e.regs[0] + bv64(_EVM_F_MEM_PTR), 8)
    mcap = load_le(e.mem, e.regs[0] + bv64(_EVM_F_MEM_CAP), 8)
    off = load_le(e.mem, e.regs[0] + bv64(_EVM_F_OUT_OFF), 8)
    olen = load_le(e.mem, e.regs[0] + bv64(_EVM_F_OUT_LEN), 8)
    ok = z3.And(mptr != bv64(0), olen != bv64(0), z3.ULE(off, mcap), z3.ULE(olen, mcap - off))
    return z3.If(
        ok,
        z3.And(
            load_le(r.mem, e.regs[1], 8) == mptr + off,
            load_le(r.mem, e.regs[2], 8) == olen,
        ),
        z3.And(load_le(r.mem, e.regs[1], 8) == bv64(0), load_le(r.mem, e.regs[2], 8) == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_frame_out_slice",
    setup=_setup_frame_out_slice,
    postcond=_post_frame_out_slice,
))


def _setup_handle_call(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    bevm = z3.BitVec("hc_bevm", 64)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.path_conds.append(z3.Or(bevm == bv64(0), bevm == bv64(_A_BEVM)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH), bv64(_A_SCR), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH_CAP), bv64(4096), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_CALL), bv64(_A_WCL), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_FRAME), bv64(_A_WFRM), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_EVM_ARENA), bevm, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("bevm", _A_BEVM, _BEVM_SIZE, False),
        _reg("brlp", _A_BRLP, 4096, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("scr", _A_SCR, 4096, True),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, True),
        _reg("frame", _A_WFRM, _EVM_FRAME_SIZE, False),
        _reg("emem", _A_EVMM, 4096, False),
    ])
    _add_rodata(st)


register_spec(ProofSpec(
    name="mako_ethrpc_handle_call",
    setup=_setup_handle_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_REVERT,
        r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


def _setup_bsearch_gas(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_WCL)
    st.regs[4] = bv64(_A_TMP1)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, False),
        _reg("gas_out", _A_TMP1, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_bsearch_gas",
    setup=_setup_bsearch_gas,
    loops=[LoopInvariant(
        label=".Lbsg_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_SRV),
            s.regs[20] == bv64(_A_WCL),
            s.regs[23] == bv64(_A_TMP1),
            z3.ULE(s.regs[24], bv64(16)),
            s.sp == e.sp - bv64(96),
            load_le(s.mem, e.sp - bv64(80), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(72), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[23],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[24],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[25],
            load_le(s.mem, e.sp - bv64(8), 8) == e.regs[26],
        ),
        variant=lambda e, s: bv64(16) - s.regs[24],
        havoc_regs=tuple(range(0, 26)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ETH_ERR_REVERT, r.regs[0] == _RPC_ERR_INT
    ),
    call_handler=_call_handler,
))


def _setup_handle_est(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH), bv64(_A_SCR), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH_CAP), bv64(4096), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_CALL), bv64(_A_WCL), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("scr", _A_SCR, 4096, True),
        _reg("call", _A_WCL, _ETH_CALL_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_estimate_gas",
    setup=_setup_handle_est,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_REVERT,
        r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


def _setup_recover_sender(st: SymState):
    st.regs[0] = bv64(_A_WTX)
    st.regs[2] = bv64(_A_SCR)
    st.regs[4] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(8192)))
    st.regions.extend([
        _reg("tx", _A_WTX, _TX_SIZE, False),
        _reg("tmp", _A_SCR, st.regs[3], True),
        _reg("sender", _A_TMP1, 20, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_recover_tx_sender",
    setup=_setup_recover_sender,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _ERR_INVALID,
        r.regs[0] == _ERR_BOUNDS,
        r.regs[0] == _ERR_CRYPTO,
    ),
    call_handler=_call_handler,
))


def _setup_persist_raw_tx(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_DATA)
    aptr = z3.BitVec("prt_ap", 64)
    acap = z3.BitVec("prt_ac", 64)
    aused = z3.BitVec("prt_au", 64)
    st.path_conds.extend([
        z3.Or(aptr == bv64(0), aptr == bv64(_A_TXA)),
        z3.ULE(acap, bv64(4096)),
        z3.ULE(st.regs[2], bv64(4096)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_ARENA), aptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_ARENA_CAP), acap, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TX_ARENA_USED), aused, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("raw", _A_DATA, st.regs[2], False),
        _reg("tx_arena", _A_TXA, 4096, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_persist_raw_tx",
    setup=_setup_persist_raw_tx,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(4096)),
    call_handler=_call_handler,
))


def _setup_admit_raw_tx(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_DATA)
    st.regs[3] = bv64(_A_SCR)
    st.regs[5] = bv64(_A_TMP1)
    pptr = z3.BitVec("art_pp", 64)
    st.path_conds.extend([
        z3.Or(pptr == bv64(0), pptr == bv64(_A_POOL)),
        z3.ULE(st.regs[2], bv64(4096)),
        z3.ULE(st.regs[4], bv64(4096)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_TXPOOL), pptr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_WORK_TX), bv64(_A_WTX), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("pool", _A_POOL, _TXPOOL_SIZE, True),
        _reg("work_tx", _A_WTX, _TX_SIZE, True),
        _reg("raw", _A_DATA, st.regs[2], False),
        _reg("rlp_tmp", _A_SCR, st.regs[4], True),
        _reg("tx_hash", _A_TMP1, 32, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_admit_raw_tx",
    setup=_setup_admit_raw_tx,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _ERR_INVALID,
        r.regs[0] == _ERR_BOUNDS,
        r.regs[0] == _ERR_CRYPTO,
        r.regs[0] == _ERR_FULL,
    ),
    call_handler=_call_handler,
))


def _setup_handle_send_raw(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH), bv64(_A_SCR), 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH_CAP), bv64(4096), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("scr", _A_SCR, 4096, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_send_raw_tx",
    setup=_setup_handle_send_raw,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _ETH_ERR_REVERT,
        r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


# ============================================================================
# Group H: Dispatchers, JSON-RPC 2.0 Entry & HTTP/1.1 Server (36..43)
# ============================================================================

def _setup_dispatch_sub(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_PAR)
    st.regs[4] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(4096)))
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[3], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


for _dname in ("mako_ethrpc_dispatch_lo", "mako_ethrpc_dispatch_hi"):
    register_spec(ProofSpec(
        name=_dname,
        setup=_setup_dispatch_sub,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK,
            r.regs[0] == _RPC_ERR_INVP,
            r.regs[0] == _ETH_ERR_REVERT,
            r.regs[0] == _ERR_BOUNDS,
        ),
        call_handler=_call_handler,
    ))


def _setup_dispatch(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_PAR)
    st.regs[4] = bv64(_A_TMP1)
    st.regs[5] = bv64(_A_OUT)
    po = z3.BitVec("dsp_po", 64)
    pl = z3.BitVec("dsp_pl", 64)
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(4096)),
        z3.ULE(po, st.regs[3]),
        z3.ULE(pl, st.regs[3] - po),
    ])
    st.mem = st.mem.store(bv64(_A_TMP1 + _RPC_REQ_PARAMS_OFF), po, 8)
    st.mem = st.mem.store(bv64(_A_TMP1 + _RPC_REQ_PARAMS_LEN), pl, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("req_buf", _A_PAR, st.regs[3], False),
        _reg("req", _A_TMP1, _RPC_REQ_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_dispatch",
    setup=_setup_dispatch,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK,
        r.regs[0] == _RPC_ERR_MNF,
        r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_REVERT,
        r.regs[0] == bv64(-32001),
        r.regs[0] == bv64(-32005),
        r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


def _setup_handle_rpc(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.regs[5] = bv64(_A_TMP1)
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(4096)),
        z3.ULE(st.regs[4], bv64(4096)),
        z3.ULE(st.regs[6], bv64(4096)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("req", _A_PAR, st.regs[2], False),
        _reg("resp", _A_OUT, st.regs[4], True),
        _reg("tmp", _A_TMP1, 4096, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_rpc",
    setup=_setup_handle_rpc,
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_BOUNDS, z3.ULE(r.regs[0], bv64(4096))),
    call_handler=_call_handler,
))


def _setup_handle_http(st: SymState):
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.regs[5] = bv64(_A_TMP1)
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(4096)),
        z3.ULE(st.regs[4], bv64(4096)),
        z3.ULE(st.regs[6], bv64(4096)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("raw", _A_PAR, st.regs[2], False),
        _reg("http_out", _A_OUT, st.regs[4], True),
        _reg("tmp", _A_TMP1, st.regs[6], True),
    ])
    _add_rodata(st)


register_spec(ProofSpec(
    name="mako_ethrpc_handle_http",
    setup=_setup_handle_http,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _ERR_NOT_FOUND, r.regs[0] == _ERR_BOUNDS, z3.ULE(r.regs[0], e.regs[4])
    ),
    call_handler=_call_handler,
))
