#!/usr/bin/env python3
from __future__ import annotations

import argparse
import bisect
import collections
import dataclasses
import difflib
import hashlib
import json
import re
import zlib
from pathlib import Path
from typing import Any, Optional

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

TERM = re.compile(
    r"(?i)(nonce|replay|expires.?after|timestamp|api wallet|agent wallet|"
    r"system[_ -]?tx|system[_ -]?nonce|core.?writer|sequence|duplicate|"
    r"already used|too old|too new|prun|signer)"
)
ASCII = re.compile(rb"[\x20-\x7e]{4,}")
SRC = re.compile(r"(?i)(?:[A-Za-z0-9_.@+:-]+[/\\])+(?:src[/\\])?[A-Za-z0-9_.@+ -]+\.rs(?::\d+(?::\d+)?)?")


@dataclasses.dataclass
class StringRec:
    offset: int
    vaddr: Optional[int]
    section: Optional[str]
    text: str


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def offset_location(elf: ELFFile, offset: int) -> tuple[Optional[int], Optional[str]]:
    for section in elf.iter_sections():
        start, size = int(section["sh_offset"]), int(section["sh_size"])
        if size and start <= offset < start + size:
            return int(section["sh_addr"]) + offset - start, section.name
    return None, None


def extract_strings(path: Path) -> list[StringRec]:
    data = path.read_bytes()
    output: list[StringRec] = []
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for match in ASCII.finditer(data):
            text = match.group().decode("latin1", "replace")
            vaddr, section = offset_location(elf, match.start())
            output.append(StringRec(match.start(), vaddr, section, text))
    return output


def function_ranges(elf: ELFFile) -> list[tuple[int, int]]:
    ranges: set[tuple[int, int]] = set()
    try:
        for entry in elf.get_dwarf_info().EH_CFI_entries():
            if isinstance(entry, FDE):
                start, size = int(entry["initial_location"]), int(entry["address_range"])
                if size:
                    ranges.add((start, size))
    except Exception:
        pass
    for section_name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(section_name)
        if section is None:
            continue
        for symbol in section.iter_symbols():
            if (
                str(symbol["st_info"]["type"]) == "STT_FUNC"
                and int(symbol["st_size"])
                and int(symbol["st_value"])
            ):
                ranges.add((int(symbol["st_value"]), int(symbol["st_size"])))
    return sorted(ranges)


def virtual_bytes(elf: ELFFile, address: int, size: int) -> bytes:
    for section in elf.iter_sections():
        start, section_size = int(section["sh_addr"]), int(section["sh_size"])
        if section["sh_type"] != "SHT_NOBITS" and start <= address and address + size <= start + section_size:
            data = section.data()
            return data[address - start : address - start + size]
    return b""


def basic_metadata(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        sections = []
        for section in elf.iter_sections():
            digest = None
            if section["sh_type"] != "SHT_NOBITS":
                try:
                    digest = hashlib.sha256(section.data()).hexdigest()
                except Exception:
                    pass
            sections.append(
                {
                    "name": section.name,
                    "addr": int(section["sh_addr"]),
                    "offset": int(section["sh_offset"]),
                    "size": int(section["sh_size"]),
                    "sha256": digest,
                }
            )
        auditable = None
        dependency_section = elf.get_section_by_name(".dep-v0")
        if dependency_section is not None:
            raw = dependency_section.data()
            for candidate in (raw, raw[1:], raw[4:], raw[8:]):
                try:
                    auditable = json.loads(zlib.decompress(candidate))
                    break
                except Exception:
                    pass
        return {
            "entry": int(elf["e_entry"]),
            "machine": str(elf["e_machine"]),
            "sections": sections,
            "auditable": auditable,
            "function_ranges": function_ranges(elf),
        }


def scan_xrefs(
    path: Path,
    strings: list[StringRec],
    ranges: list[tuple[int, int]],
) -> dict[int, list[dict[str, Any]]]:
    targets = []
    for string in strings:
        if string.vaddr is not None and TERM.search(string.text):
            targets.append(
                (
                    string.vaddr,
                    string.vaddr + len(string.text.encode("latin1", "replace")),
                    string.text,
                )
            )
    pages: dict[int, list[tuple[int, int, str]]] = collections.defaultdict(list)
    for target in targets:
        for page in range(target[0] >> 12, (target[1] >> 12) + 1):
            pages[page].append(target)
    starts = [start for start, _ in ranges]
    found: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
    disassembler = Cs(CS_ARCH_X86, CS_MODE_64)
    disassembler.detail = True
    disassembler.skipdata = True
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name(".text")
        if text is None:
            return {}
        for instruction in disassembler.disasm(text.data(), int(text["sh_addr"])):
            values: list[int] = []
            try:
                for operand in instruction.operands:
                    if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                        values.append(instruction.address + instruction.size + int(operand.mem.disp))
                    elif operand.type == X86_OP_IMM and int(operand.imm) > 0x10000:
                        values.append(int(operand.imm))
            except Exception:
                continue
            for value in values:
                for start, end, text_value in pages.get(value >> 12, []):
                    if start <= value <= end:
                        index = bisect.bisect_right(starts, instruction.address) - 1
                        if index >= 0 and instruction.address < ranges[index][0] + ranges[index][1]:
                            found[ranges[index][0]].append(
                                {"insn": instruction.address, "target": value, "text": text_value}
                            )
    return found


def normalize_instruction(instruction: Any) -> str:
    operands = re.sub(r"0x[0-9a-f]+", "HEX", instruction.op_str)
    operands = re.sub(r"\b-?\d{4,}\b", "IMM", operands)
    return instruction.mnemonic + " " + operands


def detailed_functions(
    path: Path,
    metadata: dict[str, Any],
    xrefs: dict[int, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    sizes = {start: size for start, size in metadata["function_ranges"]}
    output = []
    disassembler = Cs(CS_ARCH_X86, CS_MODE_64)
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for start, refs in sorted(xrefs.items()):
            size = sizes.get(start, 0)
            raw = virtual_bytes(elf, start, size)
            instructions: list[str] = []
            normalized: list[str] = []
            calls: list[str] = []
            for instruction in disassembler.disasm(raw, start):
                normalized.append(normalize_instruction(instruction))
                instructions.append(f"0x{instruction.address:x}: {instruction.mnemonic} {instruction.op_str}")
                if instruction.mnemonic == "call":
                    calls.append(instruction.op_str)
            output.append(
                {
                    "start": start,
                    "size": size,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "normalized_sha256": hashlib.sha256("\n".join(normalized).encode()).hexdigest(),
                    "refs": refs,
                    "calls": calls,
                    "instructions": instructions,
                }
            )
    return output


def pair_functions(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[tuple[float, int, int]] = []
    for old_index, old_function in enumerate(old):
        old_terms = {ref["text"] for ref in old_function["refs"]}
        for new_index, new_function in enumerate(new):
            new_terms = {ref["text"] for ref in new_function["refs"]}
            common = old_terms & new_terms
            if not common:
                continue
            ratio = difflib.SequenceMatcher(
                None,
                old_function["instructions"],
                new_function["instructions"],
                autojunk=False,
            ).ratio()
            candidates.append((ratio + min(0.2, 0.02 * len(common)), old_index, new_index))
    candidates.sort(reverse=True)
    used_old: set[int] = set()
    used_new: set[int] = set()
    output = []
    for score, old_index, new_index in candidates:
        if old_index in used_old or new_index in used_new:
            continue
        used_old.add(old_index)
        used_new.add(new_index)
        old_function, new_function = old[old_index], new[new_index]
        diff = list(
            difflib.unified_diff(
                old_function["instructions"],
                new_function["instructions"],
                fromfile=f"old_{old_function['start']:x}",
                tofile=f"new_{new_function['start']:x}",
                lineterm="",
            )
        )
        output.append(
            {
                "score": min(1.0, score),
                "old": {key: value for key, value in old_function.items() if key != "instructions"},
                "new": {key: value for key, value in new_function.items() if key != "instructions"},
                "diff": diff[:2000],
            }
        )
    for index, function in enumerate(old):
        if index not in used_old:
            output.append(
                {
                    "score": None,
                    "old": {key: value for key, value in function.items() if key != "instructions"},
                    "new": None,
                }
            )
    for index, function in enumerate(new):
        if index not in used_new:
            output.append(
                {
                    "score": None,
                    "old": None,
                    "new": {key: value for key, value in function.items() if key != "instructions"},
                }
            )
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--out", type=Path, default=Path("fast.json"))
    args = parser.parse_args()

    metadata: dict[str, dict[str, Any]] = {}
    string_sets: dict[str, list[StringRec]] = {}
    functions: dict[str, list[dict[str, Any]]] = {}
    for label, path in (("old", args.old), ("new", args.new)):
        print(f"basic {label}", flush=True)
        metadata[label] = basic_metadata(path)
        print(f"strings {label}", flush=True)
        string_sets[label] = extract_strings(path)
        print(f"xrefs {label}", flush=True)
        xrefs = scan_xrefs(path, string_sets[label], metadata[label]["function_ranges"])
        print(f"details {label}", flush=True)
        functions[label] = detailed_functions(path, metadata[label], xrefs)

    def term_texts(label: str) -> list[str]:
        return sorted({record.text for record in string_sets[label] if TERM.search(record.text)})

    def source_paths(label: str) -> list[str]:
        return sorted({match.group(0) for record in string_sets[label] for match in SRC.finditer(record.text)})

    old_terms, new_terms = set(term_texts("old")), set(term_texts("new"))
    old_sources, new_sources = set(source_paths("old")), set(source_paths("new"))
    old_sections = {section["name"]: section for section in metadata["old"]["sections"]}
    new_sections = {section["name"]: section for section in metadata["new"]["sections"]}
    section_diff = []
    for name in sorted(set(old_sections) | set(new_sections)):
        old_section, new_section = old_sections.get(name), new_sections.get(name)
        section_diff.append(
            {
                "name": name,
                "old_size": old_section and old_section["size"],
                "new_size": new_section and new_section["size"],
                "delta": (new_section and new_section["size"] or 0)
                - (old_section and old_section["size"] or 0),
                "identical": bool(
                    old_section
                    and new_section
                    and old_section["sha256"] == new_section["sha256"]
                ),
            }
        )

    report = {
        "old": {
            "path": str(args.old),
            "size": args.old.stat().st_size,
            "sha256": sha256(args.old),
            "metadata": metadata["old"],
        },
        "new": {
            "path": str(args.new),
            "size": args.new.stat().st_size,
            "sha256": sha256(args.new),
            "metadata": metadata["new"],
        },
        "section_diff": section_diff,
        "nonce_strings": {
            "added": sorted(new_terms - old_terms),
            "removed": sorted(old_terms - new_terms),
            "old": sorted(old_terms),
            "new": sorted(new_terms),
        },
        "source_paths": {
            "added": sorted(new_sources - old_sources),
            "removed": sorted(old_sources - new_sources),
        },
        "nonce_functions": {
            "old": functions["old"],
            "new": functions["new"],
            "pairs": pair_functions(functions["old"], functions["new"]),
        },
    }
    args.out.write_text(json.dumps(report, indent=2))
    print(
        json.dumps(
            {
                "old_sha256": report["old"]["sha256"],
                "new_sha256": report["new"]["sha256"],
                "added_nonce_strings": report["nonce_strings"]["added"],
                "removed_nonce_strings": report["nonce_strings"]["removed"],
                "old_nonce_function_count": len(functions["old"]),
                "new_nonce_function_count": len(functions["new"]),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
