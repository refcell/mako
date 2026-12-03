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
    addend: int = 0


@dataclasses.dataclass(frozen=True)
class RodataSection:
    name: str
    base_addr: int
    data: bytes


@dataclasses.dataclass(frozen=True)
class FuncImage:
    name: str
    obj_path: str
    start_addr: int
    end_addr: int
    insns: Dict[int, Tuple[int, Optional[Reloc]]]
    local_syms: Dict[int, str]
    all_text_syms: Dict[int, str]
    rodata_sections: Tuple[RodataSection, ...] = ()
    rodata_syms: Dict[str, Tuple[str, int]] = dataclasses.field(default_factory=dict)
    obj_format: str = "macho"


_NM_RE = re.compile(r"^([0-9a-fA-F]+)\s+([Tt])\s+(\S+)$")
_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+")
_RELOC_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:ARM64_RELOC|R_AARCH64)\w*)\s+(\S+)")
_ADDEND_SPLIT_RE = re.compile(r"^(.+?)([+-])(0x[0-9a-fA-F]+|[0-9]+)$")
_SEC_HDR_RE = re.compile(r"^Contents of section ([^:]+):$")
_RODATA_EXACT = frozenset({
    "__TEXT,__text",
    "__TEXT,__const",
    "__TEXT,__cstring",
    "__TEXT,__literal4",
    "__TEXT,__literal8",
    "__TEXT,__literal16",
    ".text",
    ".rodata",
})
SUPPORTED_RELOCS = frozenset({
    # Mach-O ARM64 relocations
    "ARM64_RELOC_BRANCH26",
    "ARM64_RELOC_PAGE21",
    "ARM64_RELOC_PAGEOFF12",
    "ARM64_RELOC_GOT_LOAD_PAGE21",
    "ARM64_RELOC_GOT_LOAD_PAGEOFF12",
    "ARM64_RELOC_ADDEND",
    # Linux ELF AArch64 relocations (ARM IHI0056B)
    "R_AARCH64_CALL26",
    "R_AARCH64_JUMP26",
    "R_AARCH64_CONDBR19",
    "R_AARCH64_TSTBR14",
    "R_AARCH64_ADR_PREL_LO21",
    "R_AARCH64_ADR_PREL_PG_HI21",
    "R_AARCH64_ADR_PREL_PG_HI21_NC",
    "R_AARCH64_ADD_ABS_LO12_NC",
    "R_AARCH64_LDST8_ABS_LO12_NC",
    "R_AARCH64_LDST16_ABS_LO12_NC",
    "R_AARCH64_LDST32_ABS_LO12_NC",
    "R_AARCH64_LDST64_ABS_LO12_NC",
    "R_AARCH64_LDST128_ABS_LO12_NC",
    "R_AARCH64_LD_PREL_LO19",
    "R_AARCH64_ADR_GOT_PAGE",
    "R_AARCH64_LD64_GOT_LO12_NC",
    "R_AARCH64_MOVW_UABS_G0",
    "R_AARCH64_MOVW_UABS_G0_NC",
    "R_AARCH64_MOVW_UABS_G1",
    "R_AARCH64_MOVW_UABS_G1_NC",
    "R_AARCH64_MOVW_UABS_G2",
    "R_AARCH64_MOVW_UABS_G2_NC",
    "R_AARCH64_MOVW_UABS_G3",
})


def _is_rodata_section(sec_name: str) -> bool:
    return sec_name in _RODATA_EXACT or sec_name.startswith(".rodata.")


def _split_target_addend(raw: str, is_elf: bool = False) -> Tuple[str, int]:
    m = _ADDEND_SPLIT_RE.match(raw)
    if not m:
        return canonical_sym(raw, is_elf=is_elf), 0
    sym = canonical_sym(m.group(1), is_elf=is_elf)
    val = int(m.group(3), 0)
    return sym, (val if m.group(2) == "+" else -val)


def canonical_sym(sym: str, is_elf: bool = False) -> str:
    """Strip Mach-O leading underscore while keeping ELF names unchanged."""
    if is_elf:
        return sym
    return sym[1:] if sym.startswith("_") else sym


def _parse_nm(
    obj_path: Path, is_elf: bool = False
) -> Tuple[List[Tuple[int, str]], Dict[int, str], Dict[int, str]]:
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
            cname = canonical_sym(raw_name, is_elf=is_elf)
            globals_list.append((addr, cname))
            all_text[addr] = cname
        elif not raw_name.startswith(("ltmp", "$")):
            local_syms[addr] = raw_name
            all_text.setdefault(addr, raw_name)
    globals_list.sort(key=lambda x: x[0])
    return globals_list, local_syms, all_text


def _parse_objdump(obj_path: Path) -> Tuple[Dict[int, Tuple[int, Optional[Reloc]]], str]:
    out = subprocess.check_output(["objdump", "-d", "-r", str(obj_path)], text=True)
    is_elf = "file format elf" in out.lower()
    obj_format = "elf" if is_elf else "macho"
    insns: Dict[int, Tuple[int, Optional[Reloc]]] = {}
    pending_addends: Dict[int, int] = {}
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
            rkind = mr.group(2)
            rtgt = mr.group(3)
            if rkind not in SUPPORTED_RELOCS:
                raise ValueError(f"unsupported relocation {rkind} at 0x{addr:x} in {obj_path}")
            if rkind == "ARM64_RELOC_ADDEND":
                pending_addends[addr] = int(rtgt, 0)
                continue
            if addr in insns:
                word, _ = insns[addr]
                sym, inline_addend = _split_target_addend(rtgt, is_elf=is_elf)
                addend = pending_addends.pop(addr, 0) + inline_addend
                insns[addr] = (word, Reloc(rkind, sym, addend))
            continue
        mi = _INSN_RE.match(line)
        if mi:
            addr = int(mi.group(1), 16)
            word = int(mi.group(2), 16)
            insns[addr] = (word, None)
    return insns, obj_format


def _parse_rodata(
    obj_path: Path, is_elf: bool = False
) -> Tuple[Tuple[RodataSection, ...], Dict[str, Tuple[str, int]]]:
    out = subprocess.check_output(["objdump", "-t", "-s", str(obj_path)], text=True)
    sections_raw: Dict[str, Tuple[int, bytearray]] = {}
    sym_lines: List[str] = []
    in_symtab = False
    cur_sec: Optional[str] = None
    for line in out.splitlines():
        if line.startswith("SYMBOL TABLE:"):
            in_symtab = True
            cur_sec = None
            continue
        mh = _SEC_HDR_RE.match(line.strip())
        if mh:
            in_symtab = False
            sec_name = mh.group(1).strip()
            cur_sec = sec_name if _is_rodata_section(sec_name) else None
            continue
        if in_symtab:
            if line.strip():
                sym_lines.append(line)
            continue
        if cur_sec is None:
            continue
        stripped = line.lstrip()
        if not stripped:
            continue
        left = stripped.split("  ", 1)[0]
        toks = left.split()
        if len(toks) < 2:
            continue
        try:
            line_addr = int(toks[0], 16)
        except ValueError:
            continue
        chunk = bytearray()
        valid = True
        for tok in toks[1:]:
            if len(tok) % 2 != 0:
                valid = False
                break
            try:
                chunk.extend(bytes.fromhex(tok))
            except ValueError:
                valid = False
                break
        if not valid or not chunk:
            continue
        if cur_sec not in sections_raw:
            sections_raw[cur_sec] = (line_addr, bytearray())
        base_addr, buf = sections_raw[cur_sec]
        expected_addr = base_addr + len(buf)
        if line_addr > expected_addr:
            buf.extend(b"\x00" * (line_addr - expected_addr))
        buf.extend(chunk)

    ro_sections = tuple(
        RodataSection(name=sec_name, base_addr=base_addr, data=bytes(buf))
        for sec_name, (base_addr, buf) in sections_raw.items()
        if len(buf) > 0
    )
    sec_set = {s.name for s in ro_sections}
    ro_syms: Dict[str, Tuple[str, int]] = {s.name: (s.name, s.base_addr) for s in ro_sections}
    for sline in sym_lines:
        parts = sline.split()
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        sec_match = next((p for p in parts[1:-1] if p in sec_set), None)
        if sec_match is None:
            continue
        sym_name = canonical_sym(parts[-1], is_elf=is_elf)
        if sym_name and not sym_name.startswith("$"):
            ro_syms[sym_name] = (sec_match, addr)
    return ro_sections, ro_syms


def load_object(obj_path: Path) -> Dict[str, FuncImage]:
    """Extract all global text functions and their exact 32-bit machine words."""
    all_insns, obj_format = _parse_objdump(obj_path)
    is_elf = obj_format == "elf"
    globals_list, local_syms, all_text = _parse_nm(obj_path, is_elf=is_elf)
    ro_sections, ro_syms = _parse_rodata(obj_path, is_elf=is_elf)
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
            rodata_sections=ro_sections,
            rodata_syms=ro_syms,
            obj_format=obj_format,
        )
    return funcs
