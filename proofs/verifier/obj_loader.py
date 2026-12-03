"""Pure-Python Mach-O 64-bit and ELF64 AArch64 object loader (zero subprocess TCB)."""

from __future__ import annotations

import dataclasses
from pathlib import Path
import struct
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

_MACHO_RELOC_NAMES: Dict[int, str] = {
    0: "ARM64_RELOC_UNSIGNED",
    1: "ARM64_RELOC_SUBTRACTOR",
    2: "ARM64_RELOC_BRANCH26",
    3: "ARM64_RELOC_PAGE21",
    4: "ARM64_RELOC_PAGEOFF12",
    5: "ARM64_RELOC_GOT_LOAD_PAGE21",
    6: "ARM64_RELOC_GOT_LOAD_PAGEOFF12",
    10: "ARM64_RELOC_ADDEND",
}

_ELF_RELOC_NAMES: Dict[int, str] = {
    263: "R_AARCH64_MOVW_UABS_G0",
    264: "R_AARCH64_MOVW_UABS_G0_NC",
    265: "R_AARCH64_MOVW_UABS_G1",
    266: "R_AARCH64_MOVW_UABS_G1_NC",
    267: "R_AARCH64_MOVW_UABS_G2",
    268: "R_AARCH64_MOVW_UABS_G2_NC",
    269: "R_AARCH64_MOVW_UABS_G3",
    273: "R_AARCH64_LD_PREL_LO19",
    274: "R_AARCH64_ADR_PREL_LO21",
    275: "R_AARCH64_ADR_PREL_PG_HI21",
    276: "R_AARCH64_ADR_PREL_PG_HI21_NC",
    277: "R_AARCH64_ADD_ABS_LO12_NC",
    278: "R_AARCH64_LDST8_ABS_LO12_NC",
    279: "R_AARCH64_TSTBR14",
    280: "R_AARCH64_CONDBR19",
    282: "R_AARCH64_JUMP26",
    283: "R_AARCH64_CALL26",
    284: "R_AARCH64_LDST16_ABS_LO12_NC",
    285: "R_AARCH64_LDST32_ABS_LO12_NC",
    286: "R_AARCH64_LDST64_ABS_LO12_NC",
    299: "R_AARCH64_LDST128_ABS_LO12_NC",
    311: "R_AARCH64_ADR_GOT_PAGE",
    312: "R_AARCH64_LD64_GOT_LO12_NC",
}

SUPPORTED_RELOCS = frozenset(_MACHO_RELOC_NAMES.values()) | frozenset(_ELF_RELOC_NAMES.values())


def _is_rodata_section(sec_name: str) -> bool:
    return sec_name in _RODATA_EXACT or sec_name.startswith(".rodata.")


def canonical_sym(sym: str, is_elf: bool = False) -> str:
    """Strip Mach-O leading underscore while keeping ELF names unchanged."""
    if is_elf:
        return sym
    return sym[1:] if sym.startswith("_") else sym


def _cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("utf-8", errors="replace")


def _load_macho64(obj_path: Path, data: bytes) -> Dict[str, FuncImage]:
    """Parse Mach-O 64-bit ARM64 relocatable object directly from bytes."""
    magic, cputype, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiiiIII", data, 0)
    if magic != 0xFEEDFACF or cputype != 0x0100000C:
        raise ValueError(f"unsupported Mach-O header in {obj_path} (cputype=0x{cputype:x})")

    sections: List[Tuple[str, int, int, int, int, int]] = []
    symoff = nsyms = stroff = 0
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                sname_b, seg_b, addr, size, foff, _, reloff, nreloc, _, _, _, _ = (
                    struct.unpack_from("<16s16sQQIIIIIIII", data, soff)
                )
                sname = sname_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                seg = seg_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append((f"{seg},{sname}", addr, size, foff, reloff, nreloc))
                soff += 80
        elif cmd == 0x02:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", data, off + 8)
        off += cmdsize

    # Parse symbol table (nlist_64: 16 bytes each).
    raw_syms: List[Tuple[str, int, int, int]] = []
    for i in range(nsyms):
        n_strx, n_type, n_sect, _, n_value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
        raw_syms.append((_cstr(data, stroff + n_strx), n_type, n_sect, n_value))

    text_sect_idx: Optional[int] = None
    ro_sections_map: Dict[int, Tuple[str, int, bytearray]] = {}
    ro_sec_names: set[str] = set()
    for idx1, (full_name, addr, size, foff, _, _) in enumerate(sections, start=1):
        if full_name == "__TEXT,__text":
            text_sect_idx = idx1
        if _is_rodata_section(full_name) and size > 0:
            ro_sections_map[idx1] = (full_name, addr, bytearray(data[foff : foff + size]))
            ro_sec_names.add(full_name)

    if text_sect_idx is None:
        return {}

    # Apply same-section SUBTRACTOR + UNSIGNED relocs (e.g. `.word L1 - L0`) to rodata bytes.
    for idx1, (_, _, sec_buf) in ro_sections_map.items():
        _, _, _, _, sec_reloff, sec_nreloc = sections[idx1 - 1]
        sub_pending: Dict[int, Tuple[int, int]] = {}
        for i in range(sec_nreloc):
            r_addr, r_info = struct.unpack_from("<iI", data, sec_reloff + i * 8)
            r_symnum = r_info & 0xFFFFFF
            r_len = 1 << ((r_info >> 25) & 3)
            r_extern = (r_info >> 27) & 1
            r_type = (r_info >> 28) & 0xF
            if r_type == 1:  # ARM64_RELOC_SUBTRACTOR
                if r_extern:
                    sub_sec, sub_val = raw_syms[r_symnum][2], raw_syms[r_symnum][3]
                else:
                    sub_sec, sub_val = r_symnum, sections[r_symnum - 1][1]
                sub_pending[r_addr] = (sub_sec, sub_val)
            elif r_type == 0 and r_addr in sub_pending:  # ARM64_RELOC_UNSIGNED paired
                sub_sec, sub_val = sub_pending.pop(r_addr)
                if r_extern:
                    add_sec, add_val = raw_syms[r_symnum][2], raw_syms[r_symnum][3]
                else:
                    add_sec, add_val = r_symnum, sections[r_symnum - 1][1]
                if sub_sec == add_sec and 0 <= r_addr and r_addr + r_len <= len(sec_buf):
                    orig = int.from_bytes(sec_buf[r_addr : r_addr + r_len], "little")
                    patched = (orig + add_val - sub_val) & ((1 << (r_len * 8)) - 1)
                    sec_buf[r_addr : r_addr + r_len] = patched.to_bytes(r_len, "little")

    ro_sections_list = [
        RodataSection(name=nm, base_addr=ad, data=bytes(buf))
        for nm, ad, buf in ro_sections_map.values()
    ]

    _, text_addr, text_size, text_foff, text_reloff, text_nreloc = sections[text_sect_idx - 1]
    all_insns: Dict[int, Tuple[int, Optional[Reloc]]] = {}
    for rel_off in range(0, text_size & ~3, 4):
        word = struct.unpack_from("<I", data, text_foff + rel_off)[0]
        all_insns[text_addr + rel_off] = (word, None)

    pending_addends: Dict[int, int] = {}
    pending_subtractor: Dict[int, int] = {}
    for i in range(text_nreloc):
        r_addr, r_info = struct.unpack_from("<iI", data, text_reloff + i * 8)
        r_symnum = r_info & 0xFFFFFF
        r_extern = (r_info >> 27) & 1
        r_type = (r_info >> 28) & 0xF
        rkind = _MACHO_RELOC_NAMES.get(r_type)
        if rkind is None:
            raise ValueError(
                f"unsupported Mach-O relocation type {r_type} at 0x{r_addr:x} in {obj_path}"
            )
        insn_addr = text_addr + r_addr
        if rkind == "ARM64_RELOC_ADDEND":
            val = r_symnum - (1 << 24) if r_symnum >= (1 << 23) else r_symnum
            pending_addends[insn_addr] = val
            continue
        if rkind == "ARM64_RELOC_SUBTRACTOR":
            sub_sec = raw_syms[r_symnum][2] if r_extern else r_symnum
            pending_subtractor[insn_addr] = sub_sec
            continue
        if rkind == "ARM64_RELOC_UNSIGNED":
            sub_sec = pending_subtractor.pop(insn_addr, None)
            add_sec = raw_syms[r_symnum][2] if r_extern else r_symnum
            if sub_sec is not None and sub_sec == add_sec:
                continue
            raise ValueError(
                f"unsupported standalone ARM64_RELOC_UNSIGNED at 0x{r_addr:x} in {obj_path}"
            )
        if r_extern:
            tgt = canonical_sym(raw_syms[r_symnum][0], is_elf=False)
        else:
            tgt = sections[r_symnum - 1][0]
        addend = pending_addends.pop(insn_addr, 0)
        if insn_addr in all_insns:
            word, _ = all_insns[insn_addr]
            all_insns[insn_addr] = (word, Reloc(rkind, tgt, addend))

    globals_list: List[Tuple[int, str]] = []
    local_syms: Dict[int, str] = {}
    all_text: Dict[int, str] = {}
    ro_syms: Dict[str, Tuple[str, int]] = {s.name: (s.name, s.base_addr) for s in ro_sections_list}

    for raw_name, n_type, n_sect, n_value in raw_syms:
        if (n_type & 0xE0) != 0 or (n_type & 0x0E) != 0x0E or n_sect == 0:
            continue
        sec_name = sections[n_sect - 1][0]
        is_ext = bool(n_type & 0x01)
        if n_sect == text_sect_idx:
            if is_ext:
                cname = canonical_sym(raw_name, is_elf=False)
                globals_list.append((n_value, cname))
                all_text[n_value] = cname
            elif not raw_name.startswith("ltmp"):
                local_syms[n_value] = raw_name
                all_text.setdefault(n_value, raw_name)
        if sec_name in ro_sec_names:
            cname = canonical_sym(raw_name, is_elf=False)
            if cname:
                ro_syms[cname] = (sec_name, n_value)

    globals_list.sort(key=lambda x: x[0])
    if not all_insns or not globals_list:
        return {}

    return _build_func_images(
        obj_path, "macho", globals_list, local_syms, all_text,
        all_insns, tuple(ro_sections_list), ro_syms, text_addr + text_size,
    )


def _load_elf64(obj_path: Path, data: bytes) -> Dict[str, FuncImage]:
    """Parse ELF64 little-endian AArch64 relocatable object directly from bytes."""
    if data[4] != 2 or data[5] != 1:
        raise ValueError(f"unsupported ELF class/endianness in {obj_path}")
    _, _, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
        struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    )
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"unsupported ELF e_machine={e_machine} in {obj_path}")

    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shdrs[e_shstrndx][4]
    sec_names = [_cstr(data, shstr_off + sh[0]) for sh in shdrs]

    symtab_idx = next((i for i, sh in enumerate(shdrs) if sh[1] == 2), None)
    if symtab_idx is None:
        return {}
    sym_sh = shdrs[symtab_idx]
    str_off = shdrs[sym_sh[6]][4]
    sym_entsize = sym_sh[9] or 24
    nsyms = sym_sh[5] // sym_entsize

    # Each entry: (name, bind, stype, shndx, value, size)
    raw_syms: List[Tuple[str, int, int, int, int, int]] = []
    for i in range(nsyms):
        st_name, st_info, _, st_shndx, st_val, st_sz = struct.unpack_from(
            "<IBBHQQ", data, sym_sh[4] + i * sym_entsize
        )
        stype = st_info & 0xF
        bind = st_info >> 4
        if stype == 3 and 0 < st_shndx < e_shnum:  # STT_SECTION
            name = sec_names[st_shndx]
        else:
            name = _cstr(data, str_off + st_name)
        raw_syms.append((name, bind, stype, st_shndx, st_val, st_sz))

    text_idx = next((i for i, n in enumerate(sec_names) if n == ".text"), None)
    if text_idx is None:
        return {}

    ro_sections_list: List[RodataSection] = []
    ro_sec_names: set[str] = set()
    for i, sh in enumerate(shdrs):
        sname = sec_names[i]
        if sh[1] == 1 and _is_rodata_section(sname) and sh[5] > 0:  # SHT_PROGBITS
            ro_sections_list.append(
                RodataSection(name=sname, base_addr=sh[3], data=data[sh[4] : sh[4] + sh[5]])
            )
            ro_sec_names.add(sname)

    # Track ARM64 ELF mapping symbols ($x code vs $d data-in-text) to skip literal-pool words.
    t_sh = shdrs[text_idx]
    t_addr, t_off, t_size = t_sh[3], t_sh[4], t_sh[5]
    map_marks: List[Tuple[int, bool]] = []
    for sname, _, _, shndx, sval, _ in raw_syms:
        if shndx == text_idx and (sname == "$x" or sname.startswith("$x.")):
            map_marks.append((sval, True))
        elif shndx == text_idx and (sname == "$d" or sname.startswith("$d.")):
            map_marks.append((sval, False))
    map_marks.sort(key=lambda x: x[0])

    all_insns: Dict[int, Tuple[int, Optional[Reloc]]] = {}
    is_code = True
    m_idx = 0
    for rel_off in range(0, t_size & ~3, 4):
        cur_addr = t_addr + rel_off
        while m_idx < len(map_marks) and map_marks[m_idx][0] <= cur_addr:
            is_code = map_marks[m_idx][1]
            m_idx += 1
        if is_code:
            word = struct.unpack_from("<I", data, t_off + rel_off)[0]
            all_insns[cur_addr] = (word, None)

    # Parse SHT_RELA sections targeting .text.
    for sh in shdrs:
        if sh[1] != 4 or sh[7] != text_idx:  # SHT_RELA targeting .text
            continue
        entsize = sh[9] or 24
        nrel = sh[5] // entsize
        for j in range(nrel):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, sh[4] + j * entsize)
            sym_i = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            rkind = _ELF_RELOC_NAMES.get(r_type)
            if rkind is None:
                raise ValueError(
                    f"unsupported ELF relocation type {r_type} at 0x{r_offset:x} in {obj_path}"
                )
            tgt = raw_syms[sym_i][0]
            insn_addr = t_addr + r_offset
            if insn_addr in all_insns:
                word, _ = all_insns[insn_addr]
                all_insns[insn_addr] = (word, Reloc(rkind, tgt, r_addend))

    globals_list: List[Tuple[int, str]] = []
    local_syms: Dict[int, str] = {}
    all_text: Dict[int, str] = {}
    ro_syms: Dict[str, Tuple[str, int]] = {s.name: (s.name, s.base_addr) for s in ro_sections_list}

    for sname, bind, stype, shndx, sval, _ in raw_syms:
        if not sname or shndx == 0 or shndx >= e_shnum or stype == 3:
            continue
        if sname.startswith("$"):
            continue
        if shndx == text_idx:
            if bind in (1, 2):  # STB_GLOBAL / STB_WEAK
                globals_list.append((sval, sname))
                all_text[sval] = sname
            else:
                local_syms[sval] = sname
                all_text.setdefault(sval, sname)
        if sec_names[shndx] in ro_sec_names:
            ro_syms[sname] = (sec_names[shndx], sval)

    globals_list.sort(key=lambda x: x[0])
    if not all_insns or not globals_list:
        return {}

    return _build_func_images(
        obj_path, "elf", globals_list, local_syms, all_text,
        all_insns, tuple(ro_sections_list), ro_syms, t_addr + t_size,
    )


def _build_func_images(
    obj_path: Path,
    obj_format: str,
    globals_list: List[Tuple[int, str]],
    local_syms: Dict[int, str],
    all_text: Dict[int, str],
    all_insns: Dict[int, Tuple[int, Optional[Reloc]]],
    ro_sections: Tuple[RodataSection, ...],
    ro_syms: Dict[str, Tuple[str, int]],
    max_addr: int,
) -> Dict[str, FuncImage]:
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


def load_object(obj_path: Path) -> Dict[str, FuncImage]:
    """Extract all global text functions and raw 32-bit machine words directly from Mach-O/ELF64."""
    data = Path(obj_path).read_bytes()
    if len(data) < 32:
        raise ValueError(f"truncated object file {obj_path}")
    if data[:4] == b"\x7fELF":
        return _load_elf64(Path(obj_path), data)
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == 0xFEEDFACF:
        return _load_macho64(Path(obj_path), data)
    raise ValueError(f"unrecognized object format (magic=0x{magic:08x}) in {obj_path}")
