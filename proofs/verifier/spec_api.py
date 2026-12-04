"""Declarative formal proof specification API and Hoare/symbolic proof engine."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
import z3

from aarch64_decode import decode_aarch64
import aarch64_sem
from aarch64_sem import (
    BV64,
    BV8,
    CALLEE_SAVED,
    CALLER_CLOBBERED,
    SIMD_CALLEE_SAVED,
    SIMD_CALLER_CLOBBERED,
    CallHandler,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    load_le,
    _has_array,
    step_insn,
    store_le,
)
from obj_loader import FuncImage


def load_u256_le(mem: z3.ArrayRef, base: z3.BitVecRef) -> z3.BitVecRef:
    """Interpret 32 bytes at base as an exact 256-bit unsigned little-endian integer."""
    w0 = load_le(mem, base + bv64(0), 8)
    w1 = load_le(mem, base + bv64(8), 8)
    w2 = load_le(mem, base + bv64(16), 8)
    w3 = load_le(mem, base + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


def load_u128_le(mem: SymMem | z3.ArrayRef, base: z3.BitVecRef) -> z3.BitVecRef:
    """Interpret 16 bytes at base as an exact 128-bit unsigned little-endian integer."""
    return load_le(mem, base, 16)


def load_be(mem: SymMem | z3.ArrayRef, addr: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
    """Load big-endian nbytes from SymMem or raw Z3 byte array."""
    parts = [load_le(mem, addr + bv64(i), 1) for i in range(nbytes)]
    return parts[0] if nbytes == 1 else z3.Concat(*parts)


def load_u256_be(mem: SymMem | z3.ArrayRef, base: z3.BitVecRef) -> z3.BitVecRef:
    """Interpret 32 bytes at base as an exact 256-bit unsigned big-endian integer."""
    return load_be(mem, base, 32)


def _as_bv64(val: int | z3.BitVecRef) -> z3.BitVecRef:
    return bv64(val) if isinstance(val, int) else val


def _mem_array(mem: SymMem | z3.ArrayRef) -> z3.ArrayRef:
    return mem.to_z3_array() if isinstance(mem, SymMem) else mem


def _in_span(addr: z3.BitVecRef, base: z3.BitVecRef, length: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.UGE(addr, base), z3.ULT(addr, base + length))


def regions_disjoint(
    base1: z3.BitVecRef,
    len1: int | z3.BitVecRef,
    base2: z3.BitVecRef,
    len2: int | z3.BitVecRef,
) -> z3.BoolRef:
    """Non-overlapping half-open interval predicate for two non-wrapping address ranges."""
    l1 = _as_bv64(len1)
    l2 = _as_bv64(len2)
    return z3.Or(z3.ULE(base1 + l1, base2), z3.ULE(base2 + l2, base1))


def mem_unchanged(entry: SymState, ret: SymState) -> z3.BoolRef:
    """Shorthand asserting ret.mem equals entry.mem at every byte."""
    return ret.mem.eq_mem(entry.mem)


_SKOLEM_COUNTER = 0


def _fresh_bv64(prefix: str) -> z3.BitVecRef:
    global _SKOLEM_COUNTER
    _SKOLEM_COUNTER += 1
    return z3.BitVec(f"{prefix}_{_SKOLEM_COUNTER}", 64)


def _resolve_allowed_spans(
    entry: SymState,
    regions: Tuple[MemRegion | str | Tuple[z3.BitVecRef, int | z3.BitVecRef], ...] | List,
    include_stack: bool,
) -> List[Tuple[z3.BitVecRef, z3.BitVecRef]]:
    spans: List[Tuple[z3.BitVecRef, z3.BitVecRef]] = []
    if include_stack:
        spans.append((entry.stack_top - bv64(entry.stack_limit), bv64(entry.stack_limit)))
    by_name = {r.name: r for r in entry.regions}
    for item in regions:
        if isinstance(item, MemRegion):
            spans.append((item.base, item.length))
        elif isinstance(item, str):
            if item not in by_name:
                raise KeyError(f"region '{item}' not found in entry.regions")
            reg = by_name[item]
            spans.append((reg.base, reg.length))
        else:
            b, ln = item
            spans.append((b, _as_bv64(ln)))
    return spans


def assert_only_modified(
    entry: SymState,
    ret: SymState,
    regions: Tuple | List = (),
    *,
    include_stack: bool = True,
    tag: str = "frame_addr",
) -> z3.BoolRef:
    """QF_AUFBV frame condition: every byte outside `regions` (and stack) is unchanged."""
    spans = _resolve_allowed_spans(entry, regions, include_stack)
    addr = _fresh_bv64(tag)
    outside = (
        z3.And(*[z3.Not(_in_span(addr, b, ln)) for b, ln in spans]) if spans else z3.BoolVal(True)
    )
    e_arr = _mem_array(entry.mem)
    r_arr = _mem_array(ret.mem)
    return z3.Implies(outside, z3.Select(r_arr, addr) == z3.Select(e_arr, addr))


def mem_frame_forall(
    entry: SymState,
    st: SymState,
    regions: Tuple | List = (),
    *,
    include_stack: bool = True,
    tag: str = "fa_addr",
) -> z3.BoolRef:
    """Quantified AUFBV frame condition safe for preconditions and inductive LoopInvariants."""
    spans = _resolve_allowed_spans(entry, regions, include_stack)
    addr = _fresh_bv64(tag)
    outside = (
        z3.And(*[z3.Not(_in_span(addr, b, ln)) for b, ln in spans]) if spans else z3.BoolVal(True)
    )
    e_arr = _mem_array(entry.mem)
    s_arr = _mem_array(st.mem)
    return z3.ForAll(
        [addr], z3.Implies(outside, z3.Select(s_arr, addr) == z3.Select(e_arr, addr))
    )


def slice_eq(
    mem1: SymMem | z3.ArrayRef,
    base1: z3.BitVecRef,
    mem2: SymMem | z3.ArrayRef,
    base2: z3.BitVecRef,
    length: int | z3.BitVecRef,
    *,
    quantified: bool = False,
    tag: str = "slice_i",
) -> z3.BoolRef:
    """Assert byte-for-byte equality of two memory slices of length `length`."""
    if isinstance(length, int) and 0 <= length <= 64 and not quantified:
        if length == 0:
            return z3.BoolVal(True)
        eqs = [
            load_le(mem1, base1 + bv64(i), 1) == load_le(mem2, base2 + bv64(i), 1)
            for i in range(length)
        ]
        return z3.And(*eqs)
    len_bv = _as_bv64(length)
    i = _fresh_bv64(tag)
    a1, a2 = _mem_array(mem1), _mem_array(mem2)
    body = z3.Implies(z3.ULT(i, len_bv), z3.Select(a1, base1 + i) == z3.Select(a2, base2 + i))
    if quantified:
        return z3.ForAll([i], body)
    return body


def slice_zero(
    mem: SymMem | z3.ArrayRef,
    base: z3.BitVecRef,
    length: int | z3.BitVecRef,
    *,
    quantified: bool = False,
    tag: str = "zero_i",
) -> z3.BoolRef:
    """Assert every byte in `[base, base + length)` equals 0."""
    if isinstance(length, int) and 0 <= length <= 64 and not quantified:
        if length == 0:
            return z3.BoolVal(True)
        return z3.And(
            *[load_le(mem, base + bv64(i), 1) == z3.BitVecVal(0, 8) for i in range(length)]
        )
    len_bv = _as_bv64(length)
    i = _fresh_bv64(tag)
    arr = _mem_array(mem)
    body = z3.Implies(z3.ULT(i, len_bv), z3.Select(arr, base + i) == z3.BitVecVal(0, 8))
    if quantified:
        return z3.ForAll([i], body)
    return body


def slice_forall(
    mem: SymMem | z3.ArrayRef,
    base: z3.BitVecRef,
    length: int | z3.BitVecRef,
    pred: Callable[[z3.BitVecRef, z3.BitVecRef], z3.BoolRef],
    *,
    quantified: bool = False,
    tag: str = "sfa_i",
) -> z3.BoolRef:
    """Assert `pred(i, mem[base + i])` for every byte offset `0 <= i < length`."""
    if isinstance(length, int) and 0 <= length <= 64 and not quantified:
        if length == 0:
            return z3.BoolVal(True)
        return z3.And(*[pred(bv64(i), load_le(mem, base + bv64(i), 1)) for i in range(length)])
    len_bv = _as_bv64(length)
    i = _fresh_bv64(tag)
    arr = _mem_array(mem)
    body = z3.Implies(z3.ULT(i, len_bv), pred(i, z3.Select(arr, base + i)))
    if quantified:
        return z3.ForAll([i], body)
    return body


def slice_exists(
    mem: SymMem | z3.ArrayRef,
    base: z3.BitVecRef,
    length: int | z3.BitVecRef,
    pred: Callable[[z3.BitVecRef, z3.BitVecRef], z3.BoolRef],
    *,
    tag: str = "sex_i",
) -> z3.BoolRef:
    """Assert there exists an offset `0 <= i < length` satisfying `pred(i, mem[base + i])`."""
    len_bv = _as_bv64(length)
    i = _fresh_bv64(tag)
    arr = _mem_array(mem)
    return z3.Exists([i], z3.And(z3.ULT(i, len_bv), pred(i, z3.Select(arr, base + i))))


@dataclasses.dataclass
class LoopInvariant:
    """Inductive Hoare loop invariant and nonnegative decreasing ranking measure."""

    label: str
    invariant: Callable[[SymState, SymState], z3.BoolRef]
    variant: Callable[[SymState, SymState], z3.BitVecRef]
    havoc_regs: Tuple[int, ...] = ()
    havoc_mem: bool = False
    havoc_sp: bool = False
    havoc_vregs: Tuple[int, ...] = ()

    def __post_init__(self) -> None:
        for r in self.havoc_regs:
            if type(r) is not int or r < 0 or r > 30:
                raise ValueError(
                    f"LoopInvariant({self.label!r}): invalid havoc_regs entry {r!r} "
                    f"(expected int 0..30)"
                )
        for r in self.havoc_vregs:
            if type(r) is not int or r < 0 or r > 31:
                raise ValueError(
                    f"LoopInvariant({self.label!r}): invalid havoc_vregs entry {r!r} "
                    f"(expected int 0..31)"
                )


@dataclasses.dataclass
class ProofSpec:
    name: str
    stack_limit: int = 256
    max_steps: int = 512
    setup: Optional[Callable[[SymState], None]] = None
    precond: Optional[Callable[[SymState], z3.BoolRef]] = None
    postcond: Optional[Callable[[SymState, SymState], z3.BoolRef]] = None
    loops: Tuple[LoopInvariant, ...] = ()
    call_handler: Optional[CallHandler] = None
    os_boundary_shim: bool = False
    expected_shim_targets: Tuple[str, ...] = ()


_REGISTRY: Dict[str, ProofSpec] = {}
ContractFn = Callable[[SymState, List[Tuple[str, z3.BoolRef]]], None]
_CONTRACTS: Dict[str, ContractFn] = {}


def register_spec(spec: ProofSpec) -> ProofSpec:
    if spec.name in _REGISTRY:
        raise ValueError(f"duplicate proof spec for {spec.name}")
    _REGISTRY[spec.name] = spec
    return spec


def get_registry() -> Dict[str, ProofSpec]:
    return dict(_REGISTRY)


def register_contract(name: str, fn: ContractFn) -> ContractFn:
    """Register a reusable compositional callee contract for an already-proved function."""
    if not name or not isinstance(name, str):
        raise ValueError("contract name must be a non-empty string")
    if name in _CONTRACTS:
        raise ValueError(f"duplicate contract registered for {name}")
    _CONTRACTS[name] = fn
    return fn


def contract(name: str) -> Callable[[ContractFn], ContractFn]:
    """Decorator registering a reusable compositional contract for `name`."""
    def _wrap(fn: ContractFn) -> ContractFn:
        return register_contract(name, fn)
    return _wrap


def get_contract_registry() -> Dict[str, ContractFn]:
    return dict(_CONTRACTS)


def has_contract(name: str) -> bool:
    return name in _CONTRACTS


def call_contract(
    st: SymState,
    target: str,
    obligations: List[Tuple[str, z3.BoolRef]],
    *,
    caller_name: str = "",
    contracts: Optional[Dict[str, ContractFn]] = None,
) -> None:
    """Invoke a registered @contract for `target`, rejecting circular self-recursion."""
    reg = _CONTRACTS if contracts is None else contracts
    if caller_name and target == caller_name:
        raise AssertionError(
            f"[{caller_name}] circular self-call via @contract('{target}') is forbidden"
        )
    fn = reg.get(target)
    if fn is None:
        raise RuntimeError(f"no @contract registered for call target '{target}'")
    sp_before = st.sp
    fn(st, obligations)
    if not st.sp.eq(sp_before):
        raise AssertionError(f"contract '{target}' violated AAPCS64 SP preservation")


def contract_return(
    st: SymState,
    tag: str,
    *,
    x0: Optional[z3.BitVecRef] = None,
    x1: Optional[z3.BitVecRef] = None,
    x2: Optional[z3.BitVecRef] = None,
    x3: Optional[z3.BitVecRef] = None,
    v0: Optional[z3.BitVecRef] = None,
) -> None:
    """Clobber AAPCS64 caller-saved registers/flags and bind specified return values."""
    clobber_caller_saved(st, f"{tag}_{st.steps}")
    if x0 is not None:
        st.regs[0] = x0
    if x1 is not None:
        st.regs[1] = x1
    if x2 is not None:
        st.regs[2] = x2
    if x3 is not None:
        st.regs[3] = x3
    if v0 is not None:
        st.write_vreg(0, v0)


def direct_call_targets(func: FuncImage) -> List[str]:
    """Extract sorted unique direct BL and external tail-call B symbol targets of `func`."""
    targets = set()
    for addr, (word, reloc) in func.insns.items():
        if ((word >> 26) & 0x1F) != 0x05:
            continue
        is_bl = bool((word >> 31) & 1)
        if is_bl:
            if reloc is not None:
                targets.add(reloc.target)
            else:
                insn = decode_aarch64(word, addr)
                sym = func.all_text_syms.get(insn.imm)
                if sym:
                    targets.add(sym)
        elif reloc is not None:
            targets.add(reloc.target)
    return sorted(targets)


def check_contract_cycles(
    funcs: Dict[str, FuncImage],
    specs: Dict[str, ProofSpec],
    contracts: Optional[Dict[str, ContractFn]] = None,
) -> None:
    """Fail closed if @contract-dispatched calls contain any self or mutual recursion cycle."""
    reg = _CONTRACTS if contracts is None else contracts
    edges: Dict[str, List[str]] = {}
    for name, func in funcs.items():
        sp = specs.get(name)
        if sp is None or sp.os_boundary_shim or sp.call_handler is not None:
            continue
        edges[name] = [t for t in direct_call_targets(func) if t in reg]
    color: Dict[str, int] = {}
    stack: List[str] = []

    def _dfs(u: str) -> None:
        color[u] = 1
        stack.append(u)
        for v in edges.get(u, ()):
            c = color.get(v, 0)
            if c == 1:
                cyc = stack[stack.index(v) :] + [v]
                raise AssertionError(f"circular @contract dependency: {' -> '.join(cyc)}")
            if c == 0:
                _dfs(v)
        stack.pop()
        color[u] = 2

    for node in sorted(edges.keys()):
        if color.get(node, 0) == 0:
            _dfs(node)


def _fresh_state(func: FuncImage, stack_limit: int) -> SymState:
    regs = {r: z3.BitVec(f"x{r}_0", 64) for r in range(31)}
    vregs = {r: z3.BitVec(f"v{r}_0", 128) for r in range(32)}
    sp0 = z3.BitVec("sp_0", 64)
    pconds: List[z3.BoolRef] = [
        z3.Extract(3, 0, sp0) == z3.BitVecVal(0, 4),
        z3.UGE(sp0, bv64(0x10000000)),
        z3.ULE(sp0, bv64(0x7FFFFFFFFFFFFFF0)),
    ]
    mem0 = SymMem(z3.Array("mem_0", BV64, BV8), (), tuple(pconds))
    return SymState(
        regs=regs,
        sp=sp0,
        n=z3.Bool("n_0"),
        z=z3.Bool("z_0"),
        c=z3.Bool("c_0"),
        v=z3.Bool("v_0"),
        mem=mem0,
        pc=func.start_addr,
        path_conds=pconds,
        regions=[],
        stack_top=sp0,
        stack_limit=stack_limit,
        vregs=vregs,
        obj_format=func.obj_format,
    )


def _needed_rodata_sections(func: FuncImage) -> List[str]:
    needed = set()
    sec_names = {s.name for s in func.rodata_sections}
    for word, reloc in func.insns.values():
        if reloc is not None and reloc.target in func.rodata_syms:
            needed.add(func.rodata_syms[reloc.target][0])
        elif reloc is None and (
            (word & 0x1F000000) == 0x10000000 or (word & 0x3B000000) == 0x18000000
        ):
            for tname in ("__TEXT,__text", ".text"):
                if tname in sec_names:
                    needed.add(tname)
    return [s.name for s in func.rodata_sections if s.name in needed]


def mount_rodata(
    entry: SymState, func: FuncImage, concrete_base: Optional[int] = None
) -> List[MemRegion]:
    """Mount referenced read-only sections into entry state; return mounted rodata MemRegions."""
    needed = set(_needed_rodata_sections(func))
    if not needed:
        return []
    ro_entries: List[Tuple[z3.BitVecRef, bytes]] = []
    ro_regions: List[MemRegion] = []
    cur_va = concrete_base if concrete_base is not None else 0
    for idx, sec in enumerate(func.rodata_sections):
        if sec.name not in needed:
            continue
        sec_len = len(sec.data)
        if concrete_base is not None:
            ro_base = bv64(cur_va)
            cur_va = (cur_va + sec_len + 0xFFFF) & ~0xFFF
        else:
            ro_base = z3.BitVec(f"robase_{idx}", 64)
            entry.path_conds.extend([
                z3.Extract(11, 0, ro_base) == z3.BitVecVal(0, 12),
                z3.UGE(ro_base, bv64(0x10000)),
                z3.ULE(ro_base, bv64(0x08000000 - sec_len)),
            ])
        entry.rodata_bases[sec.name] = (ro_base, sec.base_addr)
        ro_entries.append((ro_base, sec.data))
        ro_regions.append(MemRegion(f"rodata:{sec.name}", ro_base, bv64(sec_len), writable=False))
    for sym, (sec_name, sym_addr) in func.rodata_syms.items():
        if sec_name in entry.rodata_bases:
            ro_base, sec_base = entry.rodata_bases[sec_name]
            entry.sym_addrs[sym] = z3.simplify(ro_base + bv64(sym_addr - sec_base))
    entry.mem = SymMem(entry.mem.base, entry.mem.writes, entry.mem.bv_conds, tuple(ro_entries))
    return ro_regions


def _has_quantifier(expr: z3.ExprRef) -> bool:
    seen = set()
    stack = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_quantifier(cur):
            return True
        stack.extend(cur.children())
    return False


def _logic_for(exprs: List[z3.BoolRef]) -> str:
    """Select the tightest SMT-LIB 2.6 logic covering quantifiers, arrays, UFs, and floats."""
    has_q = False
    has_arr = False
    has_uf = False
    has_fp = False
    seen: set[int] = set()
    stack: List[z3.ExprRef] = list(exprs)
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_quantifier(cur):
            has_q = True
            if has_fp:
                break
            stack.append(cur.body())
            continue
        sk = cur.sort_kind()
        if sk == z3.Z3_ARRAY_SORT:
            has_arr = True
        elif sk in (z3.Z3_FLOATING_POINT_SORT, z3.Z3_ROUNDING_MODE_SORT):
            has_fp = True
            if has_q:
                break
        if z3.is_app(cur) and cur.num_args() > 0:
            if cur.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                has_uf = True
        stack.extend(cur.children())
    if has_q:
        return "AUFBVFP" if has_fp else "AUFBV"
    if has_arr:
        return "QF_AUFBVFP" if has_fp else "QF_AUFBV"
    if has_uf:
        return "QF_UFBVFP" if has_fp else "QF_UFBV"
    return "QF_BVFP" if has_fp else "QF_BV"


def _is_sat(conds: List[z3.BoolRef]) -> bool:
    if not conds:
        return True
    logic = _logic_for(conds)
    if logic in ("QF_AUFBV", "AUFBV"):
        bv_only = [c for c in conds if not _has_array(c) and not _has_quantifier(c)]
        if bv_only and len(bv_only) < len(conds):
            s0 = z3.SolverFor(_logic_for(bv_only))
            if any(_has_nonlinear(c) for c in bv_only):
                s0.set("timeout", 250)
            s0.add(*bv_only)
            if s0.check() == z3.unsat:
                return False
    s = z3.SolverFor(logic)
    if logic in ("AUFBV", "AUFBVFP"):
        s.set("expand_select_store", True)
    if logic == "QF_AUFBV" or any(_has_nonlinear(c) for c in conds):
        s.set("timeout", 500)
    s.add(*conds)
    return s.check() != z3.unsat


def _flatten_and(expr: z3.BoolRef) -> List[z3.BoolRef]:
    out: List[z3.BoolRef] = []
    stack: List[z3.BoolRef] = [expr]
    while stack:
        e = stack.pop()
        if z3.is_and(e):
            stack.extend(reversed(e.children()))
        elif not z3.is_true(e):
            out.append(e)
    return out


_NONLINEAR_OPS = frozenset((
    z3.Z3_OP_BMUL, z3.Z3_OP_BUDIV, z3.Z3_OP_BSDIV,
    z3.Z3_OP_BUREM, z3.Z3_OP_BSREM, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BSDIV_I,
))


def _has_nonlinear(expr: z3.ExprRef) -> bool:
    seen: set = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_app(n):
            if n.decl().kind() in _NONLINEAR_OPS and not any(
                z3.is_bv_value(c) for c in n.children()
            ):
                return True
            stack.extend(n.children())
    return False


def _has_store(expr: z3.ExprRef) -> bool:
    seen: set = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_app(n):
            if n.decl().kind() == z3.Z3_OP_STORE:
                return True
            stack.extend(n.children())
    return False


_MUL_DIV_OPS = {
    z3.Z3_OP_BMUL,
    z3.Z3_OP_BUDIV,
    z3.Z3_OP_BSDIV,
    z3.Z3_OP_BUREM,
    z3.Z3_OP_BSREM,
    z3.Z3_OP_BUDIV_I,
    z3.Z3_OP_BSDIV_I,
    z3.Z3_OP_BUREM_I,
    z3.Z3_OP_BSREM_I,
}


def _has_mul_div(expr: z3.ExprRef) -> bool:
    seen: set = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_app(n):
            if n.decl().kind() in _MUL_DIV_OPS:
                return True
            stack.extend(n.children())
    return False


def _max_bv_width(expr: z3.ExprRef) -> int:
    seen: set = set()
    stack: List[z3.ExprRef] = [expr]
    best = 0
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_bv_sort(n.sort()):
            w = n.sort().size()
            if w > best:
                best = w
        if z3.is_app(n):
            stack.extend(n.children())
    return best


def _expand_select_store(expr: z3.ExprRef, limit: int = 4096) -> Optional[z3.ExprRef]:
    """Expand Select(Store(a, i, v), j) -> If(j == i, v, Select(a, j)) up to `limit` nodes."""
    ss_memo: Dict[int, Tuple[z3.ExprRef, z3.ExprRef]] = {}
    aborted = [False]

    def _exp_ss(node: z3.ExprRef) -> z3.ExprRef:
        nid = node.get_id()
        ent = ss_memo.get(nid)
        if ent is not None:
            return ent[1]
        if len(ss_memo) > limit:
            aborted[0] = True
            return node
        ch = [_exp_ss(c) for c in node.children()]
        if aborted[0]:
            return node
        if z3.is_select(node) and z3.is_store(ch[0]):
            arr = ch[0]
            idx_e = ch[1]
            while z3.is_store(arr):
                diff = z3.simplify(idx_e - arr.arg(1))
                if z3.is_bv_value(diff):
                    if diff.as_long() == 0:
                        res_n = arr.arg(2)
                        ss_memo[nid] = (node, res_n)
                        return res_n
                    arr = arr.arg(0)
                    continue
                res_n = z3.If(
                    idx_e == arr.arg(1),
                    arr.arg(2),
                    _exp_ss(z3.Select(arr.arg(0), idx_e)),
                )
                ss_memo[nid] = (node, res_n)
                return res_n
            res_n = z3.Select(arr, idx_e)
        elif ch:
            res_n = node.decl()(*ch)
        else:
            res_n = node
        ss_memo[nid] = (node, res_n)
        return res_n

    out = _exp_ss(expr)
    return None if aborted[0] else out


def _collect_var_names(exprs: List[z3.ExprRef]) -> set:
    names: set = set()
    seen: set = set()
    stack: List[z3.ExprRef] = list(exprs)
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_const(n) and n.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            names.add(n.decl().name())
        if z3.is_quantifier(n):
            stack.append(n.body())
        elif z3.is_app(n):
            stack.extend(n.children())
    return names


def _is_unary_lambda(expr: z3.ExprRef) -> bool:
    return z3.is_quantifier(expr) and expr.is_lambda() and expr.num_vars() == 1


def _sel_beta(arr: z3.ExprRef, idx: z3.BitVecRef) -> z3.ExprRef:
    if _is_unary_lambda(arr):
        return z3.substitute_vars(arr.body(), idx)
    if z3.is_app(arr) and arr.decl().kind() == z3.Z3_OP_STORE:
        return z3.If(idx == arr.arg(1), arr.arg(2), _sel_beta(arr.arg(0), idx))
    return z3.Select(arr, idx)


def _select_indices(exprs: List[z3.ExprRef], arr_id: int) -> List[z3.ExprRef]:
    idxs: List[z3.ExprRef] = []
    seen: set = set()
    stack: List[z3.ExprRef] = list(exprs)
    while stack:
        n = stack.pop()
        nid = n.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_app(n):
            if n.decl().kind() == z3.Z3_OP_SELECT and n.arg(0).get_id() == arr_id:
                idxs.append(n.arg(1))
            stack.extend(n.children())
    return idxs


def _abstract_selects_norm(expr: z3.ExprRef) -> z3.ExprRef:
    """Sound over-approximation: abstract Select & array-taking UFs to fresh BV/Bool."""
    cache: Dict[int, z3.ExprRef] = {}
    sel_map: Dict[Tuple[object, ...], z3.ExprRef] = {}
    keep: List[z3.ExprRef] = []

    def _rec(n: z3.ExprRef) -> z3.ExprRef:
        nid = n.get_id()
        hit = cache.get(nid)
        if hit is not None:
            return hit
        if z3.is_app(n):
            dk = n.decl().kind()
            if dk == z3.Z3_OP_SELECT and z3.is_bv_sort(n.sort()):
                arr = _rec(n.arg(0))
                idx = z3.simplify(_rec(n.arg(1)))
                keep.append(arr)
                keep.append(idx)
                skey: Tuple[object, ...] = ("sel", arr.get_id(), idx.get_id())
                vf = sel_map.get(skey)
                if vf is None:
                    vf = z3.BitVec(f"__mako_sel_{len(sel_map)}", n.sort().size())
                    sel_map[skey] = vf
                cache[nid] = vf
                return vf
            ch = n.children()
            if (
                dk == z3.Z3_OP_UNINTERPRETED
                and ch
                and any(z3.is_array(c) for c in ch)
                and (z3.is_bv_sort(n.sort()) or z3.is_bool(n))
            ):
                norm_exprs = tuple(
                    _rec(c) if z3.is_array(c) else z3.simplify(_rec(c)) for c in ch
                )
                keep.extend(norm_exprs)
                norm_ids = tuple(e.get_id() for e in norm_exprs)
                ukey: Tuple[object, ...] = ("uf", n.decl().get_id(), norm_ids)
                uv = sel_map.get(ukey)
                if uv is None:
                    if z3.is_bool(n):
                        uv = z3.Bool(f"__mako_uf_{len(sel_map)}")
                    else:
                        uv = z3.BitVec(f"__mako_uf_{len(sel_map)}", n.sort().size())
                    sel_map[ukey] = uv
                cache[nid] = uv
                return uv
            nch = [_rec(c) for c in ch]
            if any(a.get_id() != b.get_id() for a, b in zip(ch, nch)):
                res = n.decl()(*nch)
            else:
                res = n
            cache[nid] = res
            return res
        cache[nid] = n
        return n

    return _rec(expr)


def _contig_mask(kv: int) -> Optional[Tuple[int, int]]:
    if kv <= 0:
        return None
    lo = (kv & -kv).bit_length() - 1
    shifted = kv >> lo
    return (lo, shifted.bit_length()) if (shifted & (shifted + 1)) == 0 else None


def _flat_concat_merged(n: z3.ExprRef) -> List[z3.ExprRef]:
    out: List[z3.ExprRef] = []
    st: List[z3.ExprRef] = [n]
    while st:
        x = st.pop()
        if z3.is_app(x):
            xk = x.decl().kind()
            if xk == z3.Z3_OP_CONCAT:
                for c in reversed(x.children()):
                    st.append(c)
                continue
            if xk == z3.Z3_OP_EXTRACT and x.num_args() == 1:
                h, l = x.params()
                src = x.arg(0)
                if h == src.sort().size() - 1 and l == 0:
                    st.append(src)
                    continue
                if z3.is_app(src) and src.decl().kind() == z3.Z3_OP_EXTRACT and src.num_args() == 1:
                    _, l2 = src.params()
                    st.append(z3.Extract(h + l2, l + l2, src.arg(0)))
                    continue
        out.append(x)
    merged: List[z3.ExprRef] = []
    for p in out:
        if (
            merged
            and z3.is_app(merged[-1])
            and merged[-1].decl().kind() == z3.Z3_OP_EXTRACT
            and z3.is_app(p)
            and p.decl().kind() == z3.Z3_OP_EXTRACT
            and merged[-1].arg(0).get_id() == p.arg(0).get_id()
        ):
            h1, l1 = merged[-1].params()
            h2, l2 = p.params()
            if l1 == h2 + 1:
                src = p.arg(0)
                if h1 == src.sort().size() - 1 and l2 == 0:
                    merged[-1] = src
                else:
                    merged[-1] = z3.Extract(h1, l2, src)
                continue
        merged.append(p)
    return merged


def _slice_concat(parts: List[z3.ExprRef], hi: int, lo: int) -> z3.ExprRef:
    total = sum(p.sort().size() for p in parts)
    cur = total
    picked: List[z3.ExprRef] = []
    for p in parts:
        pw = p.sort().size()
        p_hi = cur - 1
        p_lo = cur - pw
        cur -= pw
        ov_hi = min(hi, p_hi)
        ov_lo = max(lo, p_lo)
        if ov_hi >= ov_lo:
            if ov_hi == p_hi and ov_lo == p_lo:
                picked.append(p)
            else:
                picked.append(z3.Extract(ov_hi - p_lo, ov_lo - p_lo, p))
    return picked[0] if len(picked) == 1 else z3.Concat(*picked)


def _rotr_args(n: z3.ExprRef) -> Optional[Tuple[z3.ExprRef, int]]:
    k = n.decl().kind()
    ch = n.children()
    if k == z3.Z3_OP_ROTATE_RIGHT and len(ch) == 1:
        return (ch[0], n.params()[0] % n.sort().size())
    if k == z3.Z3_OP_EXT_ROTATE_RIGHT and len(ch) == 2 and z3.is_bv_value(ch[1]):
        return (ch[0], ch[1].as_long() % n.sort().size())
    return None


def _bv_bit_range(n: z3.ExprRef) -> Tuple[int, int]:
    w = n.sort().size()
    if z3.is_bv_value(n):
        v = n.as_long()
        return (w, -1) if v == 0 else ((v & -v).bit_length() - 1, v.bit_length() - 1)
    if not z3.is_app(n):
        return (0, w - 1)
    k = n.decl().kind()
    ch = n.children()
    if k == z3.Z3_OP_ZERO_EXT:
        return _bv_bit_range(ch[0])
    if k == z3.Z3_OP_BSHL and len(ch) == 2 and z3.is_bv_value(ch[1]):
        sh = ch[1].as_long()
        return (w, -1) if sh >= w else (sh, w - 1)
    if k == z3.Z3_OP_BLSHR and len(ch) == 2 and z3.is_bv_value(ch[1]):
        sh = ch[1].as_long()
        return (w, -1) if sh >= w else (0, w - 1 - sh)
    if k == z3.Z3_OP_BAND and len(ch) == 2:
        r0, r1 = _bv_bit_range(ch[0]), _bv_bit_range(ch[1])
        lo_i, hi_i = max(r0[0], r1[0]), min(r0[1], r1[1])
        return (w, -1) if lo_i > hi_i else (lo_i, hi_i)
    return (0, w - 1)


def _try_qflia_unsat(
    prop: z3.BoolRef,
    timeout_ms: int = 50,
    allow_nia: bool = False,
    wide: bool = False,
) -> bool:
    """Sound mod-2^w QF_LIA/QF_NIA abstraction for pointer/interval/wide-BV/mul obligations."""
    if _has_quantifier(prop):
        return False
    if z3.is_true(prop):
        return True
    vars_map: Dict[Tuple[object, ...], z3.ExprRef] = {}
    divrem_map: Dict[Tuple[int, int, int], Tuple[z3.ArithRef, z3.ArithRef]] = {}
    uf_decls: Dict[int, z3.FuncDeclRef] = {}
    bounds: List[z3.BoolRef] = []
    cache: Dict[int, z3.ExprRef] = {}
    has_nia = [False]
    keep: List[z3.ExprRef] = []

    def _fresh_int(key: Tuple[object, ...], width: int) -> z3.ArithRef:
        iv = vars_map.get(key)
        if iv is None:
            iv = z3.Int(f"__mako_lia_{len(vars_map)}")
            vars_map[key] = iv
            bounds.append(z3.And(iv >= 0, iv < (1 << width)))
        return iv

    def _signed_int(a: z3.ArithRef, w: int) -> z3.ArithRef:
        half = 1 << (w - 1)
        return z3.If(a < half, a, a - (1 << w))

    def _extract_bits(a: z3.ArithRef, sw: int, hi: int, lo: int) -> z3.ArithRef:
        if hi == sw - 1 and lo == 0:
            return a
        if hi == lo == sw - 1:
            return z3.If(a >= (1 << (sw - 1)), z3.IntVal(1), z3.IntVal(0))
        if lo == 0 and sw - (hi + 1) == 1:
            mod = 1 << (hi + 1)
            return z3.If(a < mod, a, a - mod)
        if lo == 0 and sw - (hi + 1) == 2:
            mod = 1 << (hi + 1)
            return z3.If(
                a < mod,
                a,
                z3.If(a < 2 * mod, a - mod, z3.If(a < 3 * mod, a - 2 * mod, a - 3 * mod)),
            )
        if hi == sw - 1 and sw - lo == 2:
            s = 1 << lo
            return z3.If(
                a < s,
                z3.IntVal(0),
                z3.If(a < 2 * s, z3.IntVal(1), z3.If(a < 3 * s, z3.IntVal(2), z3.IntVal(3))),
            )
        r = _fresh_int(("extr", a.get_id(), hi, lo), hi - lo + 1)
        if lo == 0:
            q = z3.Int(f"__mako_liaeq_{len(vars_map)}_{len(bounds)}")
            bounds.append(z3.And(q >= 0, q < (1 << (sw - hi - 1)), a == (1 << (hi + 1)) * q + r))
        elif hi == sw - 1:
            lo_r = z3.Int(f"__mako_liaer_{len(vars_map)}_{len(bounds)}")
            bounds.append(z3.And(lo_r >= 0, lo_r < (1 << lo), a == (1 << lo) * r + lo_r))
        else:
            q = z3.Int(f"__mako_liaeq_{len(vars_map)}_{len(bounds)}")
            lo_r = z3.Int(f"__mako_liaer_{len(vars_map)}_{len(bounds)}")
            bounds.append(
                z3.And(
                    q >= 0,
                    q < (1 << (sw - hi - 1)),
                    lo_r >= 0,
                    lo_r < (1 << lo),
                    a == (1 << (hi + 1)) * q + (1 << lo) * r + lo_r,
                )
            )
        return r

    def _extract_bv(n: z3.ExprRef, hi: int, lo: int) -> Optional[z3.ExprRef]:
        sw = n.sort().size()
        if hi == sw - 1 and lo == 0:
            return _rec(n)
        if z3.is_app(n):
            k = n.decl().kind()
            ch = n.children()
            if k == z3.Z3_OP_EXTRACT and len(ch) == 1:
                _, l2 = n.params()
                return _extract_bv(ch[0], hi + l2, lo + l2)
            if k == z3.Z3_OP_CONCAT:
                parts = _flat_concat_merged(n)
                keep.extend(parts)
                sl = _slice_concat(parts, hi, lo)
                keep.append(sl)
                return _rec(sl)
            if k == z3.Z3_OP_ZERO_EXT:
                inner = ch[0]
                iw = inner.sort().size()
                if lo >= iw:
                    return z3.IntVal(0)
                return _extract_bv(inner, min(hi, iw - 1), lo)
            rr = _rotr_args(n)
            if rr is not None:
                base_n, sh = rr
                if sh == 0:
                    return _extract_bv(base_n, hi, lo)
                s_lo = (lo + sh) % sw
                s_hi = (hi + sh) % sw
                if s_lo <= s_hi and (hi - lo) == (s_hi - s_lo):
                    return _extract_bv(base_n, s_hi, s_lo)
            if hi == lo and k in (z3.Z3_OP_BXOR, z3.Z3_OP_BOR, z3.Z3_OP_BAND) and len(ch) == 2:
                b0, b1 = _extract_bv(ch[0], hi, lo), _extract_bv(ch[1], hi, lo)
                if b0 is not None and b1 is not None:
                    if k == z3.Z3_OP_BXOR:
                        return z3.If(b0 == b1, z3.IntVal(0), z3.IntVal(1))
                    if k == z3.Z3_OP_BOR:
                        return z3.If(z3.Or(b0 != 0, b1 != 0), z3.IntVal(1), z3.IntVal(0))
                    return z3.If(z3.And(b0 == 1, b1 == 1), z3.IntVal(1), z3.IntVal(0))
        a = _rec(n)
        return None if a is None else _extract_bits(a, sw, hi, lo)
    def _rec(n: z3.ExprRef) -> Optional[z3.ExprRef]:
        nid = n.get_id()
        hit = cache.get(nid)
        if hit is not None:
            return hit
        if z3.is_true(n) or z3.is_false(n):
            cache[nid] = n
            return n
        if z3.is_bv_value(n):
            res: z3.ExprRef = z3.IntVal(n.as_long())
            cache[nid] = res
            return res
        if z3.is_const(n):
            if z3.is_bv_sort(n.sort()):
                res = _fresh_int(("v", nid), n.sort().size())
            elif z3.is_bool(n):
                res = n
            else:
                return None
            cache[nid] = res
            return res
        if not z3.is_app(n):
            return None
        k = n.decl().kind()
        ch = n.children()
        if k == z3.Z3_OP_SELECT and z3.is_bv_sort(n.sort()):
            idx_s = z3.simplify(ch[1])
            keep.append(idx_s)
            skey = ("sel", ch[0].get_id(), idx_s.get_id())
            res = _fresh_int(skey, n.sort().size())
        elif (
            k == z3.Z3_OP_UNINTERPRETED
            and ch
            and (z3.is_bv_sort(n.sort()) or z3.is_bool(n))
        ):
            if any(z3.is_array(c) for c in ch):
                norm_exprs = tuple(c if z3.is_array(c) else z3.simplify(c) for c in ch)
                keep.extend(norm_exprs)
                norm = tuple(e.get_id() for e in norm_exprs)
                ukey: Tuple[object, ...] = ("ufa", n.decl().get_id(), norm)
                if z3.is_bool(n):
                    bv = vars_map.get(ukey)
                    if bv is None:
                        bv = z3.Bool(f"__mako_liab_{len(vars_map)}")
                        vars_map[ukey] = bv
                    res = bv
                else:
                    res = _fresh_int(ukey, n.sort().size())
            else:
                rc = [_rec(c) for c in ch]
                if any(x is None for x in rc):
                    return None
                did = n.decl().get_id()
                fd = uf_decls.get(did)
                if fd is None:
                    doms = [z3.BoolSort() if z3.is_bool(c) else z3.IntSort() for c in ch]
                    rng = z3.BoolSort() if z3.is_bool(n) else z3.IntSort()
                    fd = z3.Function(f"__mako_liaf_{len(uf_decls)}", *doms, rng)
                    uf_decls[did] = fd
                res = fd(*rc)
                if z3.is_bv_sort(n.sort()):
                    bounds.append(z3.And(res >= 0, res < (1 << n.sort().size())))
        elif wide and k == z3.Z3_OP_ZERO_EXT and len(ch) == 1:
            res = _rec(ch[0])
            if res is None:
                return None
        elif k == z3.Z3_OP_CONCAT and (wide or (allow_nia and n.sort().size() <= 64)):
            parts = _flat_concat_merged(n) if wide else ch
            if wide:
                keep.extend(parts)
            if len(parts) == 1:
                res = _rec(parts[0])
                if res is None:
                    return None
            else:
                rc = [_rec(c) for c in parts]
                if any(x is None for x in rc):
                    return None
                acc = rc[0]
                for c, r in zip(parts[1:], rc[1:]):
                    acc = acc * (1 << c.sort().size()) + r
                res = acc
        elif k == z3.Z3_OP_EXTRACT and len(ch) == 1:
            hi, lo = n.params()
            sw = ch[0].sort().size()
            if wide:
                res = _extract_bv(ch[0], hi, lo)
                if res is None:
                    return None
            elif hi == sw - 1 and lo == 0:
                a = _rec(ch[0])
                if a is None:
                    return None
                res = a
            elif hi == lo == sw - 1:
                a = _rec(ch[0])
                if a is None:
                    return None
                res = z3.If(a >= (1 << (sw - 1)), z3.IntVal(1), z3.IntVal(0))
            elif allow_nia and lo == 0 and sw <= 64:
                a = _rec(ch[0])
                if a is None:
                    return None
                m = 1 << (hi + 1)
                r = _fresh_int(("extr", a.get_id(), hi), hi + 1)
                q = z3.Int(f"__mako_liaeq_{len(vars_map)}_{len(bounds)}")
                bounds.append(z3.And(q >= 0, q < (1 << (sw - hi - 1)), a == m * q + r))
                res = r
            else:
                res = _fresh_int(("op", nid), n.sort().size())
        elif wide and _rotr_args(n) is not None:
            rr = _rotr_args(n)
            assert rr is not None
            base_n, sh = rr
            sw = n.sort().size()
            if sh == 0:
                res = _rec(base_n)
                if res is None:
                    return None
            else:
                lo_p = _extract_bv(base_n, sh - 1, 0)
                hi_p = _extract_bv(base_n, sw - 1, sh)
                if lo_p is None or hi_p is None:
                    return None
                res = lo_p * (1 << (sw - sh)) + hi_p
        elif wide and k == z3.Z3_OP_BLSHR and len(ch) == 2 and z3.is_bv_value(ch[1]):
            sw = n.sort().size()
            sh = ch[1].as_long()
            if sh == 0:
                res = _rec(ch[0])
            elif sh >= sw:
                res = z3.IntVal(0)
            else:
                res = _extract_bv(ch[0], sw - 1, sh)
            if res is None:
                return None
        elif wide and k == z3.Z3_OP_BSHL and len(ch) == 2 and z3.is_bv_value(ch[1]):
            sw = n.sort().size()
            sh = ch[1].as_long()
            if sh == 0:
                res = _rec(ch[0])
            elif sh >= sw:
                res = z3.IntVal(0)
            else:
                lo_p = _extract_bv(ch[0], sw - sh - 1, 0)
                res = None if lo_p is None else lo_p * (1 << sh)
            if res is None:
                return None
        elif wide and k == z3.Z3_OP_BAND and len(ch) == 2:
            w = n.sort().size()
            all1 = (1 << w) - 1
            if z3.is_bv_value(ch[0]) or z3.is_bv_value(ch[1]):
                kv = ch[0].as_long() if z3.is_bv_value(ch[0]) else ch[1].as_long()
                vc = ch[1] if z3.is_bv_value(ch[0]) else ch[0]
                if kv == 0:
                    res = z3.IntVal(0)
                elif kv == all1:
                    res = _rec(vc)
                    if res is None:
                        return None
                elif z3.is_bv_value(vc):
                    res = z3.IntVal(kv & vc.as_long())
                elif (
                    z3.is_app(vc)
                    and vc.decl().kind() == z3.Z3_OP_ITE
                    and z3.is_bv_value(vc.arg(1))
                    and z3.is_bv_value(vc.arg(2))
                ):
                    c0 = _rec(vc.arg(0))
                    if c0 is None:
                        return None
                    res = z3.If(
                        c0,
                        z3.IntVal(kv & vc.arg(1).as_long()),
                        z3.IntVal(kv & vc.arg(2).as_long()),
                    )
                else:
                    cm = _contig_mask(kv)
                    if cm is not None:
                        lo_m, m_len = cm
                        bits = _extract_bv(vc, lo_m + m_len - 1, lo_m)
                        if bits is None:
                            return None
                        res = bits * (1 << lo_m) if lo_m > 0 else bits
                    else:
                        va = _rec(vc)
                        if va is None:
                            return None
                        fr = _fresh_int(("op", nid), w)
                        res = z3.If(
                            va == 0,
                            z3.IntVal(0),
                            z3.If(va == all1, z3.IntVal(kv), fr),
                        )
            else:
                a, b = _rec(ch[0]), _rec(ch[1])
                if a is None or b is None:
                    return None
                if z3.is_int_value(a) and z3.is_int_value(b):
                    res = z3.IntVal(a.as_long() & b.as_long())
                else:
                    r0, r1 = _bv_bit_range(ch[0]), _bv_bit_range(ch[1])
                    if r0[0] > r1[1] or r1[0] > r0[1]:
                        res = z3.IntVal(0)
                    else:
                        fr = _fresh_int(("op", nid), w)
                        bounds.append(z3.And(fr <= a, fr <= b))
                        b01 = z3.If(z3.And(a == 1, b == 1), z3.IntVal(1), z3.IntVal(0))
                        res = z3.If(
                            z3.Or(a == 0, b == 0),
                            z3.IntVal(0),
                            z3.If(
                                a == all1,
                                b,
                                z3.If(b == all1, a, z3.If(z3.And(a <= 1, b <= 1), b01, fr)),
                            ),
                        )
        elif wide and k == z3.Z3_OP_BOR and len(ch) == 2:
            w = n.sort().size()
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            if z3.is_int_value(a) and z3.is_int_value(b):
                res = z3.IntVal(a.as_long() | b.as_long())
            else:
                r0, r1 = _bv_bit_range(ch[0]), _bv_bit_range(ch[1])
                if r0[0] > r1[1] or r1[0] > r0[1]:
                    res = a + b
                else:
                    fr = _fresh_int(("op", nid), w)
                    bounds.append(z3.And(fr >= a, fr >= b, fr <= a + b))
                    b01 = z3.If(z3.Or(a != 0, b != 0), z3.IntVal(1), z3.IntVal(0))
                    res = z3.If(
                        a == 0, b, z3.If(b == 0, a, z3.If(z3.And(a <= 1, b <= 1), b01, fr))
                    )
        elif wide and k == z3.Z3_OP_BXOR and len(ch) == 2:
            w = n.sort().size()
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            if z3.is_int_value(a) and z3.is_int_value(b):
                res = z3.IntVal(a.as_long() ^ b.as_long())
            else:
                r0, r1 = _bv_bit_range(ch[0]), _bv_bit_range(ch[1])
                if r0[0] > r1[1] or r1[0] > r0[1]:
                    res = a + b
                else:
                    fr = _fresh_int(("op", nid), w)
                    bounds.append(z3.Implies(a != b, z3.And(fr >= 1, fr <= a + b)))
                    b01 = z3.If(a == b, z3.IntVal(0), z3.IntVal(1))
                    res = z3.If(
                        a == 0,
                        b,
                        z3.If(
                            b == 0,
                            a,
                            z3.If(a == b, z3.IntVal(0), z3.If(z3.And(a <= 1, b <= 1), b01, fr)),
                        ),
                    )
        elif wide and k == z3.Z3_OP_BNOT and len(ch) == 1:
            a = _rec(ch[0])
            if a is None:
                return None
            res = z3.IntVal((1 << n.sort().size()) - 1) - a
        elif wide and k == z3.Z3_OP_BNEG and len(ch) == 1:
            a = _rec(ch[0])
            if a is None:
                return None
            mod = 1 << n.sort().size()
            res = z3.If(a == 0, z3.IntVal(0), mod - a)
        elif k in (z3.Z3_OP_AND, z3.Z3_OP_OR, z3.Z3_OP_NOT, z3.Z3_OP_IMPLIES):
            rc = [_rec(c) for c in ch]
            if any(x is None for x in rc):
                return None
            if k == z3.Z3_OP_AND:
                res = z3.And(*rc)
            elif k == z3.Z3_OP_OR:
                res = z3.Or(*rc)
            elif k == z3.Z3_OP_NOT:
                res = z3.Not(rc[0])
            else:
                res = z3.Implies(rc[0], rc[1])
        elif k in (z3.Z3_OP_EQ, z3.Z3_OP_DISTINCT) and len(ch) == 2:
            if z3.is_bv_sort(ch[0].sort()) or z3.is_bool(ch[0]):
                a, b = _rec(ch[0]), _rec(ch[1])
                if a is None or b is None:
                    return None
                res = (a == b) if k == z3.Z3_OP_EQ else (a != b)
            else:
                res = z3.Bool(f"__mako_liab_{nid}")
        elif k == z3.Z3_OP_ITE:
            c0, t1, e2 = _rec(ch[0]), _rec(ch[1]), _rec(ch[2])
            if c0 is None or t1 is None or e2 is None:
                return None
            res = z3.If(c0, t1, e2)
        elif k in (z3.Z3_OP_ULEQ, z3.Z3_OP_ULT, z3.Z3_OP_UGEQ, z3.Z3_OP_UGT):
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            if k == z3.Z3_OP_ULEQ:
                res = a <= b
            elif k == z3.Z3_OP_ULT:
                res = a < b
            elif k == z3.Z3_OP_UGEQ:
                res = a >= b
            else:
                res = a > b
        elif wide and k in (z3.Z3_OP_SLEQ, z3.Z3_OP_SLT, z3.Z3_OP_SGEQ, z3.Z3_OP_SGT):
            w = ch[0].sort().size()
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            sa, sb = _signed_int(a, w), _signed_int(b, w)
            if k == z3.Z3_OP_SLEQ:
                res = sa <= sb
            elif k == z3.Z3_OP_SLT:
                res = sa < sb
            elif k == z3.Z3_OP_SGEQ:
                res = sa >= sb
            else:
                res = sa > sb
        elif k == z3.Z3_OP_BADD:
            mod = 1 << n.sort().size()
            rc = [_rec(c) for c in ch]
            if any(x is None for x in rc):
                return None
            acc = rc[0]
            for t in rc[1:]:
                sm = acc + t
                acc = z3.If(sm < mod, sm, sm - mod)
            res = acc
        elif k == z3.Z3_OP_BSUB:
            mod = 1 << n.sort().size()
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            res = z3.If(a >= b, a - b, a - b + mod)
        elif k == z3.Z3_OP_BMUL and len(ch) == 2 and (
            z3.is_bv_value(ch[0]) or z3.is_bv_value(ch[1])
        ):
            w = n.sort().size()
            mod = 1 << w
            kv = ch[0].as_long() if z3.is_bv_value(ch[0]) else ch[1].as_long()
            var_arg = ch[1] if z3.is_bv_value(ch[0]) else ch[0]
            a = _rec(var_arg)
            if a is None:
                return None
            if kv == 0:
                res = z3.IntVal(0)
            elif kv == 1:
                res = a
            elif kv == mod - 1:
                res = z3.If(a == 0, z3.IntVal(0), mod - a)
            else:
                m = _fresh_int(("mulm", a.get_id(), kv, w), w)
                q = z3.Int(f"__mako_liamq_{len(vars_map)}_{len(bounds)}")
                bounds.append(z3.And(q >= 0, q < kv, a * kv == mod * q + m))
                res = m
        elif allow_nia and k == z3.Z3_OP_BMUL and len(ch) == 2 and (
            n.sort().size() <= (128 if wide else 64)
        ):
            w = n.sort().size()
            mod = 1 << w
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            has_nia[0] = True
            w0 = (
                ch[0].arg(0).sort().size()
                if (z3.is_app(ch[0]) and ch[0].decl().kind() == z3.Z3_OP_ZERO_EXT)
                else ch[0].sort().size()
            )
            w1 = (
                ch[1].arg(0).sort().size()
                if (z3.is_app(ch[1]) and ch[1].decl().kind() == z3.Z3_OP_ZERO_EXT)
                else ch[1].sort().size()
            )
            if wide and w0 + w1 <= w:
                res = a * b
            else:
                m = _fresh_int(("muln", a.get_id(), b.get_id(), w), w)
                q = z3.Int(f"__mako_niamq_{len(vars_map)}_{len(bounds)}")
                bounds.append(z3.And(q >= 0, a * b == mod * q + m))
                res = m
        elif (
            k in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BUREM, z3.Z3_OP_BUREM_I)
            and len(ch) == 2
            and z3.is_bv_value(ch[1])
            and ch[1].as_long() > 0
        ):
            w = n.sort().size()
            mod = 1 << w
            kv = ch[1].as_long()
            a = _rec(ch[0])
            if a is None:
                return None
            dr_key = (a.get_id(), kv, w)
            qr = divrem_map.get(dr_key)
            if qr is None:
                qv = z3.Int(f"__mako_liadq_{len(divrem_map)}")
                rv = z3.Int(f"__mako_liadr_{len(divrem_map)}")
                bounds.append(z3.And(qv >= 0, qv < mod, rv >= 0, rv < kv, a == kv * qv + rv))
                qr = (qv, rv)
                divrem_map[dr_key] = qr
            res = qr[0] if k in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I) else qr[1]
        elif (
            allow_nia
            and wide
            and k in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BUREM, z3.Z3_OP_BUREM_I)
            and len(ch) == 2
            and n.sort().size() <= 64
        ):
            w = n.sort().size()
            mod = 1 << w
            a, b = _rec(ch[0]), _rec(ch[1])
            if a is None or b is None:
                return None
            has_nia[0] = True
            dr_key = (a.get_id(), b.get_id(), w)
            qr = divrem_map.get(dr_key)
            if qr is None:
                qv = z3.Int(f"__mako_niadq_{len(divrem_map)}")
                rv = z3.Int(f"__mako_niadr_{len(divrem_map)}")
                bounds.append(
                    z3.If(
                        b == 0,
                        z3.And(qv == mod - 1, rv == a),
                        z3.And(qv >= 0, qv < mod, rv >= 0, rv < b, a == b * qv + rv),
                    )
                )
                qr = (qv, rv)
                divrem_map[dr_key] = qr
            res = qr[0] if k in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I) else qr[1]
        elif z3.is_bv_sort(n.sort()):
            res = _fresh_int(("op", nid), n.sort().size())
        elif z3.is_bool(n):
            res = z3.Bool(f"__mako_liab_{nid}")
        else:
            return None
        cache[nid] = res
        return res

    out = _rec(prop)
    if out is None:
        return False
    base_l = ("QF_UFNIA" if uf_decls else "QF_NIA") if has_nia[0] else (
        "QF_UFLIA" if uf_decls else "QF_LIA"
    )
    s = z3.SolverFor(base_l)
    s.set("timeout", timeout_ms)
    s.add(*bounds, z3.Not(out))
    return s.check() == z3.unsat


def _try_monotone_fastpath(prop: z3.BoolRef, logic: str) -> bool:
    """Sound monotonicity / array-extensionality fast-paths (only returns True on Z3 UNSAT)."""
    if not z3.is_implies(prop):
        return False
    hyps = _flatten_and(prop.arg(0))
    goal = prop.arg(1)
    if logic == "AUFBV":
        goal_q = _has_quantifier(goal)
        # 1. Drop quantified hypotheses for a quantifier-free goal (entailment monotonicity).
        if not goal_q:
            qf = [h for h in hyps if not _has_quantifier(h)]
            if len(qf) < len(hyps):
                s = z3.SolverFor(_logic_for(qf + [goal]))
                s.set("timeout", 500)
                s.add(*qf, z3.Not(goal))
                if s.check() == z3.unsat:
                    return True
        # 2. Array-extensionality Skolemization + unary Lambda beta-reduction into QF_AUFBV.
        if z3.is_eq(goal) and z3.is_array(goal.arg(0)):
            lhs, rhs = goal.arg(0), goal.arg(1)
            dom = lhs.sort().domain()
            if z3.is_bv_sort(dom):
                used = _collect_var_names(hyps + [goal])
                kname = "__mako_ext_k"
                n = 0
                while kname in used:
                    n += 1
                    kname = f"__mako_ext_k_{n}"
                k = z3.BitVec(kname, dom.size())
                neg_goal = _sel_beta(lhs, k) != _sel_beta(rhs, k)
                qf_hyps = [h for h in hyps if not _has_quantifier(h)]
                inst: List[z3.BoolRef] = []
                for h in hyps:
                    if _has_quantifier(h) and z3.is_eq(h) and z3.is_array(h.arg(0)):
                        a, b = h.arg(0), h.arg(1)
                        if a.sort() == lhs.sort():
                            inst.append(_sel_beta(a, k) == _sel_beta(b, k))
                            for arr in (a, b):
                                if not _is_unary_lambda(arr):
                                    for idx in _select_indices(qf_hyps + [neg_goal], arr.get_id()):
                                        inst.append(_sel_beta(a, idx) == _sel_beta(b, idx))
                all_c = qf_hyps + inst + [neg_goal]
                if not any(_has_quantifier(c) for c in all_c):
                    s = z3.SolverFor(_logic_for(all_c))
                    s.set("timeout", 2000)
                    s.add(*all_c)
                    if s.check() == z3.unsat:
                        return True
        # 2a. Unary ForAll goal: fresh Skolem + universal instantiation + Select(Store) -> QF_UFLIA.
        if z3.is_quantifier(goal) and goal.is_forall() and goal.num_vars() == 1:
            used = _collect_var_names(hyps + [goal])
            sk_name = "__mako_fa_sk"
            n = 0
            while sk_name in used:
                n += 1
                sk_name = f"__mako_fa_sk_{n}"
            sk = z3.Const(sk_name, goal.var_sort(0))
            body = z3.substitute_vars(goal.body(), sk)
            if not _has_quantifier(body):
                qf_h = [h for h in hyps if not _has_quantifier(h)]
                inst_h: List[z3.BoolRef] = []
                for h in hyps:
                    if (
                        z3.is_quantifier(h)
                        and h.is_forall()
                        and h.num_vars() == 1
                        and h.var_sort(0) == sk.sort()
                    ):
                        hb = z3.substitute_vars(h.body(), sk)
                        if not _has_quantifier(hb):
                            inst_h.append(hb)
                if inst_h:
                    cand = _expand_select_store(z3.Implies(z3.And(*(qf_h + inst_h)), body))
                    if cand is not None and _try_qflia_unsat(cand, timeout_ms=500):
                        return True
        return False
    # 2b. Cone-of-influence hypothesis slicing for pure QF_BV goals under many hypotheses.
    if (
        logic in ("QF_BV", "QF_UFBV", "QF_AUFBV")
        and len(hyps) >= 8
        and not _has_array(goal)
        and not _has_nonlinear(goal)
    ):
        g_vars = _collect_var_names([goal])
        if g_vars:
            sub_h: List[z3.BoolRef] = []
            hop_h: List[z3.BoolRef] = []
            for h in hyps:
                if _has_array(h) or _has_nonlinear(h):
                    continue
                hv = _collect_var_names([h])
                if not hv:
                    continue
                if hv <= g_vars:
                    sub_h.append(h)
                    hop_h.append(h)
                elif hv & g_vars:
                    hop_h.append(h)
            if sub_h and len(sub_h) < len(hyps):
                s = z3.SolverFor(_logic_for(sub_h + [goal]))
                s.set("timeout", 25)
                s.add(*sub_h, z3.Not(goal))
                if s.check() == z3.unsat:
                    return True
            if hop_h and len(hop_h) < len(hyps) and len(hop_h) != len(sub_h):
                s = z3.SolverFor(_logic_for(hop_h + [goal]))
                s.set("timeout", 25)
                s.add(*hop_h, z3.Not(goal))
                if s.check() == z3.unsat:
                    return True
    # 2c. Fast exact mod-2^w QF_LIA / QF_UFLIA abstraction (pointer/interval/const-div).
    if logic in ("QF_BV", "QF_UFBV", "QF_AUFBV") and _try_qflia_unsat(prop, timeout_ms=40):
        return True
    # 3. Drop nonlinear mul/div/rem hypotheses for a linear goal (entailment monotonicity).
    if not _has_nonlinear(goal):
        lin = [h for h in hyps if not _has_nonlinear(h)]
        if len(lin) < len(hyps):
            s = z3.SolverFor(_logic_for(lin + [goal]))
            s.set("timeout", 500)
            s.add(*lin, z3.Not(goal))
            if s.check() == z3.unsat:
                return True
    # 4. Drop array hypotheses when the goal (or a non-array Or-disjunct) is pure QF_BV.
    if logic == "QF_AUFBV":
        bv_hyps: Optional[List[z3.BoolRef]] = None
        if not _has_array(goal):
            bv_hyps = [h for h in hyps if not _has_array(h)]
            if len(bv_hyps) < len(hyps):
                s = z3.SolverFor(_logic_for(bv_hyps + [goal]))
                s.set("timeout", 250)
                s.add(*bv_hyps, z3.Not(goal))
                if s.check() == z3.unsat:
                    return True
        elif z3.is_or(goal):
            bv_disjs = [d for d in goal.children() if not _has_array(d)]
            if bv_disjs:
                bv_hyps = [h for h in hyps if not _has_array(h)]
                s = z3.SolverFor(_logic_for(bv_hyps + bv_disjs))
                s.set("timeout", 100)
                s.add(*bv_hyps, z3.Not(z3.Or(*bv_disjs)))
                if s.check() == z3.unsat:
                    return True
    # 5. Normalized-index Select abstraction into pure QF_BV (over-approximation).
    if logic == "QF_AUFBV":
        abs_p = _abstract_selects_norm(prop)
        abs_logic = _logic_for([abs_p])
        if abs_logic in ("QF_BV", "QF_UFBV"):
            s = z3.SolverFor(abs_logic)
            wide_ro = (
                not z3.is_and(goal)
                and not _has_store(prop)
                and not _has_mul_div(prop)
                and _max_bv_width(goal) >= 256
            )
            s.set("timeout", 3000 if wide_ro else 150)
            s.add(z3.Not(abs_p))
            if s.check() == z3.unsat:
                return True
    # 5b. QF_AUFBV Select(Store) expansion in single-conjunct goal -> QF_UFLIA.
    if logic == "QF_AUFBV" and not z3.is_and(goal) and _has_store(goal):
        exp_p = _expand_select_store(prop, limit=512)
        if exp_p is not None and exp_p.get_id() != prop.get_id():
            if _try_qflia_unsat(exp_p, timeout_ms=60):
                return True
    # 5c. Wide (>=128-bit) linear QF_LIA/QF_UFLIA abstraction (multi-limb field/u256 arithmetic).
    if logic in ("QF_BV", "QF_UFBV", "QF_AUFBV") and _max_bv_width(prop) >= 65:
        cand_w: Optional[z3.ExprRef] = (
            _expand_select_store(prop, limit=4096) if _has_store(goal) else prop
        )
        if cand_w is not None and _try_qflia_unsat(cand_w, timeout_ms=400, wide=True):
            return True
    # 6. Sound exact mod-2^w QF_NIA abstraction for nonlinear symbolic multiplication/division.
    if logic in ("QF_BV", "QF_UFBV", "QF_AUFBV") and _has_nonlinear(prop):
        cand_n: Optional[z3.ExprRef] = (
            _expand_select_store(prop, limit=4096) if _has_store(goal) else prop
        )
        if cand_n is not None and _try_qflia_unsat(
            cand_n, timeout_ms=1000, allow_nia=True, wide=True
        ):
            return True
    return False


def _split_quantified_goal(prop: z3.BoolRef) -> List[z3.BoolRef]:
    """Split `Implies(P, And(A, B, ...))` into equivalent per-conjunct obligations for AUFBV."""
    if not (z3.is_implies(prop) and _has_quantifier(prop)):
        return [prop]
    lhs, rhs = prop.children()
    if not z3.is_and(rhs):
        return [prop]
    parts: List[z3.BoolRef] = []
    for ch in rhs.children():
        parts.extend(_split_quantified_goal(z3.Implies(lhs, ch)))
    return parts


def _prove_atom(
    name: str, prop: z3.BoolRef, emit_dir: Optional[Path], fn_name: str, idx: int
) -> None:
    if emit_dir is not None:
        from smt2_cert import lower_portable_smt2
        prop = lower_portable_smt2(prop)
    logic = _logic_for([prop])
    if emit_dir is None and _try_monotone_fastpath(prop, logic):
        return
    s = z3.SolverFor(logic)
    if logic in ("AUFBV", "AUFBVFP"):
        s.set("expand_select_store", True)
    s.add(z3.Not(prop))
    if emit_dir is not None:
        emit_dir.mkdir(parents=True, exist_ok=True)
        safe_fn = fn_name.replace("::", "__").replace("/", "_")
        smt_path = emit_dir / f"{safe_fn}__{idx:04d}_{name}.smt2"
        body = s.to_smt2().strip()
        if not body.endswith("(check-sat)"):
            body = f"{body}\n(check-sat)"
        smt_path.write_text(f"(set-logic {logic})\n{body}\n")
    res = s.check()
    if res != z3.unsat:
        model_info = ""
        if res == z3.sat:
            model_info = f" counterexample={s.model()}"
        raise AssertionError(f"[{fn_name}] proof obligation '{name}' FAILED ({res}){model_info}")


def _prove_single(
    name: str, prop: z3.BoolRef, emit_dir: Optional[Path], fn_name: str, idx: int
) -> None:
    if emit_dir is not None:
        _prove_atom(name, prop, emit_dir, fn_name, idx)
        return
    logic = _logic_for([prop])
    if _try_monotone_fastpath(prop, logic):
        return
    if z3.is_implies(prop) and z3.is_and(prop.arg(1)) and (
        logic == "QF_AUFBV" or _has_nonlinear(prop)
    ):
        lhs = prop.arg(0)
        conjs = [
            c
            for c in _flatten_and(prop.arg(1))
            if not z3.is_true(c)
            and not (z3.is_eq(c) and c.arg(0).get_id() == c.arg(1).get_id())
        ]
        if not conjs:
            return
        if len(conjs) > 1:
            s = z3.SolverFor(logic)
            s.set("timeout", 250)
            s.add(z3.Not(prop))
            res = s.check()
            if res == z3.unsat:
                return
            if res == z3.sat:
                raise AssertionError(
                    f"[{fn_name}] proof obligation '{name}' FAILED (sat)"
                    f" counterexample={s.model()}"
                )
            rem: List[Tuple[int, z3.BoolRef]] = []
            for ci, c in enumerate(conjs):
                sub = z3.Implies(lhs, c)
                if not _try_monotone_fastpath(sub, _logic_for([sub])):
                    rem.append((ci, sub))
            if not rem:
                return
            if len(rem) == len(conjs) and len(conjs) <= 2:
                _prove_atom(name, prop, None, fn_name, idx)
                return
            for ci, sub in rem:
                _prove_atom(f"{name}_c{ci}", sub, None, fn_name, idx)
            return
        prop = z3.Implies(lhs, conjs[0])
    _prove_atom(name, prop, None, fn_name, idx)


def _prove_obligation(
    name: str, prop: z3.BoolRef, emit_dir: Optional[Path], fn_name: str, idx: int = 0
) -> int:
    parts = _split_quantified_goal(prop)
    if len(parts) == 1:
        _prove_single(name, parts[0], emit_dir, fn_name, idx)
        return 1
    for sub_i, sub_p in enumerate(parts):
        _prove_single(f"{name}_c{sub_i}", sub_p, emit_dir, fn_name, idx * 100 + sub_i)
    return len(parts)


def check_smt2_file(path: Path) -> Tuple[str, str]:
    """Independently re-verify one SMT-LIB2 certificate with Z3 proof-object construction."""
    from smt2_cert import audit_smt2_script, verify_z3_proof_object

    raw = path.read_bytes()
    logic, err, _ = audit_smt2_script(path.name, raw)
    if err is not None:
        raise AssertionError(err)
    assert logic is not None
    txt = raw.decode("utf-8")
    ctx = z3.Context("proof", True)
    s = z3.SolverFor(logic, ctx=ctx)
    if logic in ("AUFBV", "AUFBVFP"):
        s.set("expand_select_store", True)
    s.from_string(txt)
    asserts = s.assertions()
    if len(asserts) == 0:
        raise AssertionError(f"[{path.name}] SMT2 certificate has zero assertions")
    res = s.check()
    if res != z3.unsat:
        raise AssertionError(f"[{path.name}] SMT2 certificate FAILED ({res})")
    rule = verify_z3_proof_object(path.name, s.proof(), asserts)
    return path.name, rule


def _verify_elf_svc_wrapper(func: FuncImage, spec: ProofSpec) -> int:
    """Formally verify a straight-line Linux ELF svc #0 stack wrapper (e.g. mako_os_clock_ns)."""
    svc_count = 0
    for addr in sorted(func.insns.keys()):
        word, _ = func.insns[addr]
        insn = decode_aarch64(word, addr)
        if insn.op == "SVC":
            svc_count += 1
        elif insn.op in ("B", "BL", "BR", "BLR", "B_COND", "CBZ", "CBNZ", "TBZ", "TBNZ"):
            raise AssertionError(f"[{func.name}] ELF OS wrapper contains branch {insn.op}")
    if svc_count != 1:
        raise AssertionError(f"[{func.name}] ELF OS wrapper must contain exactly 1 SVC")
    entry = _fresh_state(func, spec.stack_limit)
    st = entry.clone()
    obligations: List[Tuple[str, z3.BoolRef]] = []
    for _ in range(len(func.insns) + 1):
        word, reloc = func.insns[st.pc]
        insn = decode_aarch64(word, st.pc)
        if insn.op == "SVC":
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obligations.append((
                f"svc_sp_align_0x{st.pc:x}",
                z3.Implies(pcond, z3.Extract(3, 0, st.sp) == z3.BitVecVal(0, 4)),
            ))
            st.regs[0] = z3.BitVec(f"svc_ret_0x{st.pc:x}", 64)
            if not st.sp.eq(entry.sp):
                st.mem = st.mem.store(st.sp, z3.BitVec(f"svc_buf_0x{st.pc:x}", 128), 16)
            st.pc += 4
            continue
        nexts = step_insn(st, insn, reloc, func, None, obligations)
        if nexts and nexts[0][0] == "ret":
            ret_st = nexts[0][1]
            pcond = z3.And(*ret_st.path_conds) if ret_st.path_conds else z3.BoolVal(True)
            abi_eqs = [ret_st.sp == entry.sp] + [
                ret_st.regs[r] == entry.regs[r] for r in CALLEE_SAVED
            ]
            obligations.append(("abi_preserve_elf_svc", z3.Implies(pcond, z3.And(*abi_eqs))))
            proved = 0
            for oidx, (oname, prop) in enumerate(obligations):
                proved += _prove_obligation(oname, prop, None, spec.name, idx=oidx)
            return proved
        st = nexts[0][1]
    raise AssertionError(f"[{func.name}] ELF OS wrapper did not return")


def _verify_os_shim(func: FuncImage, spec: ProofSpec) -> int:
    """Verify thin OS boundary shims contain ONLY direct branch + constant setup."""
    if len(func.insns) > 8:
        if func.obj_format == "elf" and len(func.insns) <= 16:
            return _verify_elf_svc_wrapper(func, spec)
        raise AssertionError(f"[{func.name}] OS shim exceeds max 8 instructions")
    seen_targets: List[str] = []
    saw_svc = False
    for addr in sorted(func.insns.keys()):
        word, reloc = func.insns[addr]
        insn = decode_aarch64(word, addr)
        if insn.op == "B" and reloc is not None:
            seen_targets.append(reloc.target)
        elif insn.op == "SVC":
            saw_svc = True
        elif insn.op in ("MOVZ", "MOVN", "MOVK", "RET") or (insn.op == "BRK" and saw_svc):
            continue
        elif (
            insn.op == "ORR_REG"
            and insn.rn == 31
            and insn.shift_amt == 0
            and insn.rd in range(0, 9)
        ):
            continue
        else:
            raise AssertionError(
                f"[{func.name}] OS shim contains non-shim instruction {insn.op} at 0x{addr:x}"
            )
    if spec.expected_shim_targets:
        for t in seen_targets:
            if t not in spec.expected_shim_targets:
                raise AssertionError(f"[{func.name}] unexpected OS shim target {t}")
    return max(1, len(func.insns))


def _resolve_label_addr(func: FuncImage, label: str) -> int:
    for addr, name in func.local_syms.items():
        if name == label:
            return addr
    raise ValueError(f"[{func.name}] loop invariant label '{label}' not found in {func.local_syms}")


def _make_havoc_loop_state(
    entry_state: SymState,
    loop: LoopInvariant,
    loop_pc: int,
    idx: int,
) -> SymState:
    st = entry_state.clone()
    st.pc = loop_pc
    st.path_conds = list(entry_state.path_conds)
    for r in loop.havoc_regs:
        st.regs[r] = z3.BitVec(f"loop{idx}_x{r}", 64)
    for r in loop.havoc_vregs:
        st.vregs[r] = z3.BitVec(f"loop{idx}_v{r}", 128)
    if loop.havoc_mem:
        st.mem = SymMem(z3.Array(f"loop{idx}_mem", BV64, BV8), rodata=entry_state.mem.rodata)
    st.sync_mem_conds()
    if loop.havoc_sp:
        st.sp = z3.BitVec(f"loop{idx}_sp", 64)
    st.n = z3.Bool(f"loop{idx}_n")
    st.z = z3.Bool(f"loop{idx}_z")
    st.c = z3.Bool(f"loop{idx}_c")
    st.v = z3.Bool(f"loop{idx}_v")
    return st


def _reduce_store_selects(
    expr: z3.ExprRef,
    bvc: Tuple[z3.BoolRef, ...],
    ic: Tuple[z3.BoolRef, ...],
) -> z3.ExprRef:
    """Soundly eliminate Store(arr, w, v) under Select(..., r) when r != w is provable."""
    memo: Dict[int, z3.ExprRef] = {}
    keep: List[Tuple[z3.ExprRef, z3.ExprRef]] = []

    def walk(e: z3.ExprRef) -> z3.ExprRef:
        eid = e.get_id()
        hit = memo.get(eid)
        if hit is not None:
            return hit
        if z3.is_select(e):
            arr = walk(e.arg(0))
            idx = walk(e.arg(1))
            while z3.is_store(arr):
                waddr = arr.arg(1)
                if idx.get_id() == waddr.get_id():
                    res = arr.arg(2)
                    keep.append((e, res))
                    memo[eid] = res
                    return res
                if aarch64_sem._ranges_disjoint(idx, 1, waddr, 1, bvc, ic):
                    arr = arr.arg(0)
                else:
                    break
            if arr.get_id() == e.arg(0).get_id() and idx.get_id() == e.arg(1).get_id():
                res = e
            else:
                res = z3.Select(arr, idx)
            keep.append((e, res))
            memo[eid] = res
            return res
        if z3.is_quantifier(e) or not z3.is_app(e) or e.num_args() == 0:
            memo[eid] = e
            return e
        orig_kids = e.children()
        kids = [walk(c) for c in orig_kids]
        if all(k.get_id() == c.get_id() for k, c in zip(kids, orig_kids)):
            memo[eid] = e
            return e
        res = e.decl()(*kids)
        keep.append((e, res))
        memo[eid] = res
        return res

    return walk(expr)
def _strip_dead_rodata_ites(
    expr: z3.ExprRef,
    ro_by_id: Dict[int, int],
    bvc: Tuple[z3.BoolRef, ...],
    ic: Tuple[z3.BoolRef, ...],
) -> z3.ExprRef:
    """Soundly rewrite `If(_in_region(addr, n, robase, rolen), ro_val, mem_val)` -> `mem_val`
    whenever non-array hypotheses `bvc`/`ic` prove `[addr, addr+n)` disjoint from rodata."""
    if not ro_by_id or not _has_array(expr):
        return expr
    memo: Dict[int, z3.ExprRef] = {}
    keep: List[Tuple[z3.ExprRef, z3.ExprRef]] = []

    def walk(e: z3.ExprRef) -> z3.ExprRef:
        eid = e.get_id()
        hit = memo.get(eid)
        if hit is not None:
            return hit
        if (
            z3.is_app(e)
            and e.decl().kind() == z3.Z3_OP_ITE
            and z3.is_and(e.arg(0))
            and e.arg(0).num_args() == 3
            and _has_array(e.arg(1))
        ):
            c0, c1 = e.arg(0).arg(0), e.arg(0).arg(1)
            if (
                z3.is_app(c0)
                and c0.decl().kind() == z3.Z3_OP_UGEQ
                and z3.is_app(c1)
                and c1.decl().kind() == z3.Z3_OP_ULEQ
                and z3.is_bv_value(c1.arg(0))
                and z3.is_bv_value(c1.arg(1))
            ):
                ro_base = c0.arg(1)
                ro_len = ro_by_id.get(ro_base.get_id())
                nbytes = c1.arg(0).as_long()
                if (
                    ro_len is not None
                    and 1 <= nbytes <= ro_len
                    and c1.arg(1).as_long() == ro_len
                    and e.arg(0).eq(
                        aarch64_sem._in_region(c0.arg(0), nbytes, ro_base, bv64(ro_len))
                    )
                    and aarch64_sem._ranges_disjoint(
                        c0.arg(0), nbytes, ro_base, ro_len, bvc, ic
                    )
                ):
                    res = walk(e.arg(2))
                    keep.append((e, res))
                    memo[eid] = res
                    return res
        if z3.is_quantifier(e) or not z3.is_app(e) or e.num_args() == 0:
            memo[eid] = e
            return e
        orig_kids = e.children()
        kids = [walk(c) for c in orig_kids]
        if all(k.get_id() == c.get_id() for k, c in zip(kids, orig_kids)):
            memo[eid] = e
            return e
        res = e.decl()(*kids)
        keep.append((e, res))
        memo[eid] = res
        return res

    return walk(expr)


def _strip_state_rodata_ites(st: SymState) -> bool:
    """Eliminate provably-unreachable rodata ITE branches from `st.path_conds`."""
    if not st.mem.rodata:
        return False
    ro_by_id = {rb.get_id(): len(rbytes) for rb, rbytes in st.mem.rodata}
    flat_bv = tuple(
        h for c in st.path_conds for h in _flatten_and(c) if not _has_array(h)
    )
    if not flat_bv:
        return False
    ic_only = aarch64_sem._conds_to_idx(flat_bv)
    changed = False
    new_conds: List[z3.BoolRef] = []
    for c in st.path_conds:
        if _has_array(c):
            nc = _strip_dead_rodata_ites(c, ro_by_id, flat_bv, ic_only)
            if nc.get_id() != c.get_id():
                changed = True
            new_conds.append(nc)
        else:
            new_conds.append(c)
    if changed:
        st.path_conds = new_conds
        st.sync_mem_conds()
    return changed



def verify_function(
    func: FuncImage,
    spec: ProofSpec,
    emit_dir: Optional[Path] = None,
    contracts: Optional[Dict[str, ContractFn]] = None,
) -> int:
    """Run full formal verification of one compiled AArch64 function. Returns obligation count."""
    if spec.os_boundary_shim:
        return _verify_os_shim(func, spec)

    entry = _fresh_state(func, spec.stack_limit)
    ro_regions = mount_rodata(entry, func)
    if spec.setup is not None:
        spec.setup(entry)

    user_regions = list(entry.regions)
    entry.regions.extend(ro_regions)
    # Regions must not overlap the function's own stack frame [sp_0 - stack_limit, sp_0).
    stack_lo = entry.stack_top - bv64(entry.stack_limit)
    ro_set = {id(r) for r in ro_regions}
    for reg in entry.regions:
        if id(reg) in ro_set and entry.stack_limit <= 0x08000000:
            continue
        entry.path_conds.append(
            z3.Or(
                z3.ULE(reg.base + reg.length, stack_lo),
                z3.UGE(reg.base, entry.stack_top),
            )
        )
        # Region must not wrap 64-bit address space.
        entry.path_conds.append(z3.ULE(reg.base, reg.base + reg.length))
    # Mounted rodata sections are pairwise disjoint and disjoint from non-rodata caller regions.
    for i, r1 in enumerate(ro_regions):
        for r2 in ro_regions[i + 1 :]:
            entry.path_conds.append(
                z3.Or(z3.ULE(r1.base + r1.length, r2.base), z3.ULE(r2.base + r2.length, r1.base))
            )
        for ureg in user_regions:
            if "robase_" in str(ureg.base):
                continue
            entry.path_conds.append(
                z3.Or(
                    z3.ULE(r1.base + r1.length, ureg.base),
                    z3.ULE(ureg.base + ureg.length, r1.base),
                )
            )
    entry.sync_mem_conds()
    _strip_state_rodata_ites(entry)
    if spec.precond is not None:
        entry.path_conds.append(spec.precond(entry))
        entry.sync_mem_conds()
        _strip_state_rodata_ites(entry)

    loop_map: Dict[int, Tuple[int, LoopInvariant]] = {}
    for idx, lp in enumerate(spec.loops):
        laddr = _resolve_label_addr(func, lp.label)
        loop_map[laddr] = (idx, lp)

    obligations: List[Tuple[str, z3.BoolRef]] = []
    # Worklist items: (SymState, origin_loop_pc, variant_at_entry, sat_checked_len)
    worklist: List[Tuple[SymState, Optional[int], Optional[z3.BitVecRef], int]] = [
        (entry.clone(), None, None, -1)
    ]

    # Seed inductive step verification from each declared loop header!
    for laddr, (idx, lp) in loop_map.items():
        lst = _make_havoc_loop_state(entry, lp, laddr, idx)
        lst.path_conds.append(lp.invariant(entry, lst))
        lst.sync_mem_conds()
        _strip_state_rodata_ites(lst)
        v0 = lp.variant(entry, lst)
        if lst.mem.rodata and _has_array(v0):
            ro_by_id = {rb.get_id(): len(rbytes) for rb, rbytes in lst.mem.rodata}
            flat_bv = tuple(
                h for c in lst.path_conds for h in _flatten_and(c) if not _has_array(h)
            )
            if flat_bv:
                v0 = _strip_dead_rodata_ites(
                    v0, ro_by_id, flat_bv, aarch64_sem._conds_to_idx(flat_bv)
                )
        worklist.append((lst, laddr, v0, -1))

    completed_returns: List[SymState] = []
    if spec.call_handler is not None:
        eff_handler: Optional[CallHandler] = spec.call_handler
    elif contracts is not None or _CONTRACTS:
        reg_map = _CONTRACTS if contracts is None else contracts

        def _auto_handler(
            cst: SymState, tgt: str, obs: List[Tuple[str, z3.BoolRef]]
        ) -> None:
            call_contract(cst, tgt, obs, caller_name=func.name, contracts=reg_map)

        eff_handler = _auto_handler
    else:
        eff_handler = None

    while worklist:
        st, origin_loop, v0, checked_len = worklist.pop()
        cur_len = len(st.path_conds)
        if cur_len != checked_len:
            if not _is_sat(st.path_conds):
                if st.steps == 0:
                    if origin_loop is None:
                        raise AssertionError(
                            f"[{func.name}] vacuous entry assumptions (precond/regions UNSAT)"
                        )
                    lbl = loop_map[origin_loop][1].label
                    raise AssertionError(
                        f"[{func.name}] vacuous LoopInvariant '{lbl}' (invariant UNSAT under entry)"
                    )
                continue
            checked_len = cur_len
            if (
                st.steps == 0
                and origin_loop is not None
                and st.mem.writes
                and st.path_conds
                and _has_store(st.path_conds[-1])
            ):
                inv_last = st.path_conds[-1]
                inv_red = _reduce_store_selects(inv_last, st.mem.bv_conds, st.mem.idx_conds)
                if inv_red.get_id() != inv_last.get_id():
                    st.path_conds[-1] = inv_red
                    st.sync_mem_conds()
        if st.steps > spec.max_steps:
            raise AssertionError(
                f"[{func.name}] symbolic execution exceeded max_steps={spec.max_steps} "
                f"(add a LoopInvariant for unbounded loops)"
            )
        if st.pc not in func.insns:
            raise AssertionError(f"[{func.name}] control flow left function at pc=0x{st.pc:x}")

        word, reloc = func.insns[st.pc]
        insn = decode_aarch64(word, st.pc)
        st.steps += 1
        nexts = step_insn(st, insn, reloc, func, eff_handler, obligations)

        for tag, nxt in nexts:
            if tag == "ret":
                completed_returns.append(nxt)
                continue
            if nxt.pc in loop_map:
                _, lp = loop_map[nxt.pc]
                pcond = z3.And(*nxt.path_conds)
                if origin_loop is None:
                    # Base case: reaching loop header establishes invariant.
                    obligations.append((
                        f"loop_base_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                elif origin_loop == nxt.pc:
                    # Inductive step: back-edge preserves invariant AND strictly decreases variant.
                    v1 = lp.variant(entry, nxt)
                    obligations.append((
                        f"loop_step_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                    obligations.append((
                        f"loop_rank_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, z3.ULT(v1, v0)),
                    ))
                else:
                    obligations.append((
                        f"loop_enter_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                continue
            worklist.append((nxt, origin_loop, v0, checked_len))

    if not completed_returns:
        raise AssertionError(f"[{func.name}] no reachable return path found")

    for ridx, ret_st in enumerate(completed_returns):
        pcond = z3.And(*ret_st.path_conds) if ret_st.path_conds else z3.BoolVal(True)
        # Universal AAPCS64 ABI preservation: X19..X30 and SP must be unchanged on return!
        abi_eqs = [ret_st.sp == entry.sp] + [
            ret_st.regs[r] == entry.regs[r] for r in CALLEE_SAVED
        ]
        for r in SIMD_CALLEE_SAVED:
            if not ret_st.vregs[r].eq(entry.vregs[r]):
                lo_ret = z3.simplify(z3.Extract(63, 0, ret_st.vregs[r]))
                lo_ent = z3.simplify(z3.Extract(63, 0, entry.vregs[r]))
                if not lo_ret.eq(lo_ent):
                    abi_eqs.append(lo_ret == lo_ent)
        obligations.append((f"abi_preserve_path{ridx}", z3.Implies(pcond, z3.And(*abi_eqs))))
        if spec.postcond is not None:
            obligations.append((
                f"postcond_path{ridx}",
                z3.Implies(pcond, spec.postcond(entry, ret_st)),
            ))

    proved_obs = 0
    for oidx, (oname, prop) in enumerate(obligations):
        proved_obs += _prove_obligation(oname, prop, emit_dir, spec.name, idx=oidx)

    return proved_obs


def clobber_caller_saved(st: SymState, tag: str) -> None:
    """Havoc AAPCS64 caller-saved registers X0..X17 and NZCV flags after a BL."""
    for r in CALLER_CLOBBERED:
        st.regs[r] = z3.BitVec(f"{tag}_x{r}", 64)
    st.n = z3.Bool(f"{tag}_n")
    st.z = z3.Bool(f"{tag}_z")
    st.c = z3.Bool(f"{tag}_c")
    st.v = z3.Bool(f"{tag}_v")
    for r in SIMD_CALLER_CLOBBERED:
        st.vregs[r] = z3.BitVec(f"{tag}_v{r}", 128)
    for r in SIMD_CALLEE_SAVED:
        if r in st.vregs:
            lo = z3.Extract(63, 0, st.vregs[r])
            st.vregs[r] = z3.Concat(z3.BitVec(f"{tag}_v{r}_hi", 64), lo)
