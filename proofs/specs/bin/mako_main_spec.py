"""100% formal machine-code proof for bin/mako/main.S (owned by node-rpc lane)."""

from typing import List, Tuple
import z3

from aarch64_sem import SymState, bv64
from spec_api import ProofSpec, clobber_caller_saved, register_spec


def _mako_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_io_vtable_init_os":
        obligations.append((
            f"io_init_stdout_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == st.sp, st.regs[1] == bv64(1))),
        ))
        clobber_caller_saved(st, f"ioi_{st.steps}")
        return
    if target == "mako_cli_run":
        obligations.append((
            f"cli_run_vt_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[2] == st.sp),
        ))
        clobber_caller_saved(st, f"run_{st.steps}")
        rc = z3.BitVec(f"cli_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target} in mako::main")


register_spec(ProofSpec(
    name="mako::main",
    call_handler=_mako_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
