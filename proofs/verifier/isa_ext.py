"""Modular ISA extension dispatcher for cache-preserving AArch64 ISA plugins."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Callable, List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState
from obj_loader import FuncImage, Reloc

VERIFIER_DIR = Path(__file__).resolve().parent

ExtDecodeFn = Callable[[int, int], Optional[Insn]]
ExtStepFn = Callable[
    [SymState, Insn, Optional[Reloc], FuncImage, List[Tuple[str, z3.BoolRef]]],
    Optional[List[Tuple[str, SymState]]],
]


def _load_extensions() -> List[Tuple[str, Path, ExtDecodeFn, ExtStepFn]]:
    exts: List[Tuple[str, Path, ExtDecodeFn, ExtStepFn]] = []
    for path in sorted(VERIFIER_DIR.glob("isa_*.py")):
        if path.name == "isa_ext.py":
            continue
        mod = importlib.import_module(path.stem)
        exts.append((path.stem, path, mod.decode_ext_insn, mod.step_ext_insn))
    return exts


_EXTENSIONS: Optional[List[Tuple[str, Path, ExtDecodeFn, ExtStepFn]]] = None


def get_extensions() -> List[Tuple[str, Path, ExtDecodeFn, ExtStepFn]]:
    global _EXTENSIONS
    if _EXTENSIONS is None:
        _EXTENSIONS = _load_extensions()
    return _EXTENSIONS


def decode_ext(w: int, pc: int) -> Optional[Insn]:
    """Try every registered ISA extension decoder (invoked ONLY when core decode misses)."""
    for _, _, dec_fn, _ in get_extensions():
        insn = dec_fn(w, pc)
        if insn is not None:
            return insn
    return None


def step_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Try every registered ISA extension executor (invoked ONLY when core step misses)."""
    for _, _, _, step_fn in get_extensions():
        res = step_fn(st, insn, reloc, func, obligations)
        if res is not None:
            return res
    return None


def used_ext_files(func: FuncImage) -> List[Path]:
    """Return sorted extension module paths actually used by any instruction word in `func`."""
    from aarch64_decode import decode_core_aarch64

    used: List[Path] = []
    seen = set()
    exts = get_extensions()
    for addr, (word, _) in func.insns.items():
        if decode_core_aarch64(word, addr) is not None:
            continue
        for name, path, dec_fn, _ in exts:
            if name in seen:
                continue
            if dec_fn(word, addr) is not None:
                seen.add(name)
                used.append(path)
                break
    return sorted(used)
