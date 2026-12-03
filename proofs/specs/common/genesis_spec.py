"""100% formal machine-code proofs for src/common/genesis/genesis.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_GEN_SIZE = 128


def _post_gen_by_id(e: SymState, r: SymState) -> z3.BoolRef:
    cid = e.regs[0]
    exp = z3.If(
        cid == bv64(8453),
        e.sym_addrs["mako_genesis_mainnet"],
        z3.If(
            cid == bv64(84532),
            e.sym_addrs["mako_genesis_sepolia"],
            z3.If(
                z3.Or(cid == bv64(901), cid == bv64(84538453)),
                e.sym_addrs["mako_genesis_devnet"],
                bv64(0),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_genesis_by_chain_id",
    postcond=_post_gen_by_id,
))


def _gen_verify_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_genesis_by_chain_id":
        cid = st.regs[0]
        res = z3.If(
            cid == bv64(8453),
            st.sym_addrs["mako_genesis_mainnet"],
            z3.If(
                cid == bv64(84532),
                st.sym_addrs["mako_genesis_sepolia"],
                z3.If(
                    z3.Or(cid == bv64(901), cid == bv64(84538453)),
                    st.sym_addrs["mako_genesis_devnet"],
                    bv64(0),
                ),
            ),
        )
        clobber_caller_saved(st, f"gb_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"beq_a_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"beq_b_{st.pc:x}")
        res = z3.BitVec(f"beq_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"beq_{st.steps}")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_gen_verify(st: SymState) -> None:
    st.regions.append(MemRegion("hash", st.regs[1], bv64(32), writable=False))
    for sym in ("mako_genesis_mainnet", "mako_genesis_sepolia", "mako_genesis_devnet"):
        addr = z3.BitVec(f"sym_{sym}", 64)
        st.sym_addrs[sym] = addr
        st.regions.append(MemRegion(sym, addr, bv64(_GEN_SIZE), writable=False))
        st.path_conds.append(addr != bv64(0))


for _fn in ("mako_genesis_verify_l2_hash", "mako_genesis_verify_l1_hash"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_gen_verify,
        call_handler=_gen_verify_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    ))
