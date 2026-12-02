"""100% formal machine-code proof for bin/mako/main.S (owned by node-rpc lane)."""

from typing import List, Tuple
import z3

from aarch64_sem import SymState, bv64
from spec_api import ProofSpec, clobber_caller_saved, register_spec


def _mako_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_write":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"os_write_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == bv64(1), z3.ULE(st.regs[2], bv64(4096)))),
        ))
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako::main")


register_spec(ProofSpec(
    name="mako::main",
    call_handler=_mako_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
