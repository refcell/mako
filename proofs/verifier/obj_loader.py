"""Load compiled AArch64 object files (.o) into raw 32-bit machine instructions."""

from __future__ import annotations

import dataclasses
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclasses.dataclass(frozen=True)
class Reloc:
    kind: str
    target: str


@dataclasses.dataclass(frozen=True)
class FuncImage:
    name: str
    obj_path: str
    start_addr: int
    end_addr: int
    insns: Dict[int, Tuple[int, Optional[Reloc]]]
    local_syms: Dict[int, str]
    all_text_syms: Dict[int, str]


_NM_RE = re.compile(r"^([0-9a-fA-F]+)\s+([Tt])\s+(\S+)$")
_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+")
_RELOC_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:ARM64_RELOC|R_AARCH64)\w*)\s+(\S+)")


def canonical_sym(sym: str) -> str:
    """Strip Mach-O leading underscore while keeping ELF names unchanged."""
    return sym[1:] if sym.startswith("_") else sym


def _parse_nm(obj_path: Path) -> Tuple[List[Tuple[int, str]], Dict[int, str], Dict[int, str]]:
    out = subprocess.check_output(["nm", "-nU", str(obj_path)], text=True)
    globals_list: List[Tuple[int, str]] = []
    local_syms: Dict[int, str] = {}
    all_text: Dict[int, str] = {}
    for line in out.splitlines():
        m = _NM_RE.match(line.strip())
        if not m:
            continue
        addr = int(m.group(1), 16)
        kind = m.group(2)
        raw_name = m.group(3)
        if kind == "T":
            cname = canonical_sym(raw_name)
            globals_list.append((addr, cname))
            all_text[addr] = cname
        elif not raw_name.startswith("ltmp"):
            local_syms[addr] = raw_name
            all_text.setdefault(addr, raw_name)
    globals_list.sort(key=lambda x: x[0])
    return globals_list, local_syms, all_text


def _parse_objdump(obj_path: Path) -> Dict[int, Tuple[int, Optional[Reloc]]]:
    out = subprocess.check_output(["objdump", "-d", "-r", str(obj_path)], text=True)
    insns: Dict[int, Tuple[int, Optional[Reloc]]] = {}
    in_text = False
    for line in out.splitlines():
        if "Disassembly of section" in line:
            in_text = ("__text" in line) or (".text" in line)
            continue
        if not in_text:
            continue
        mr = _RELOC_RE.match(line)
        if mr:
            addr = int(mr.group(1), 16)
            if addr in insns:
                word, _ = insns[addr]
                insns[addr] = (word, Reloc(mr.group(2), canonical_sym(mr.group(3))))
            continue
        mi = _INSN_RE.match(line)
        if mi:
            addr = int(mi.group(1), 16)
            word = int(mi.group(2), 16)
            insns[addr] = (word, None)
    return insns


def load_object(obj_path: Path) -> Dict[str, FuncImage]:
    """Extract all global text functions and their exact 32-bit machine words."""
    globals_list, local_syms, all_text = _parse_nm(obj_path)
    all_insns = _parse_objdump(obj_path)
    if not all_insns or not globals_list:
        return {}
    max_addr = max(all_insns.keys()) + 4
    funcs: Dict[str, FuncImage] = {}
    for idx, (start, name) in enumerate(globals_list):
        end = globals_list[idx + 1][0] if idx + 1 < len(globals_list) else max_addr
        fn_insns = {a: v for a, v in all_insns.items() if start <= a < end}
        fn_locals = {a: s for a, s in local_syms.items() if start <= a < end}
        funcs[name] = FuncImage(
            name=name,
            obj_path=str(obj_path),
            start_addr=start,
            end_addr=end,
            insns=fn_insns,
            local_syms=fn_locals,
            all_text_syms=all_text,
        )
    return funcs
