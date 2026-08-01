# ============================================
# MalRes - ELF Analyzer
# Analysis of Linux ELF executables
# ============================================

import struct
from typing import Dict, Any, List
from datetime import datetime

from backend.app.analyzers.base import BaseAnalyzer


class ELFAnalyzer(BaseAnalyzer):
    """
    Analyzer for Linux ELF (Executable and Linkable Format) binaries.
    Parses headers, sections, symbols, and detects suspicious characteristics.
    Uses manual parsing with struct for zero external dependencies.
    Falls back to lief if available for deeper analysis.
    """

    name = "elf_analyzer"
    description = "Analyze Linux ELF binary structure"

    # ELF magic bytes
    ELF_MAGIC = b"\x7fELF"

    # ELF type constants
    ET_TYPES = {0: "NONE", 1: "REL (Relocatable)", 2: "EXEC (Executable)",
                3: "DYN (Shared Object)", 4: "CORE"}

    # Machine types
    EM_TYPES = {
        0: "None", 3: "x86 (i386)", 8: "MIPS", 20: "PowerPC",
        40: "ARM", 43: "SPARC v9", 62: "x86_64 (AMD64)",
        183: "AArch64 (ARM64)", 243: "RISC-V"
    }

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """Analyze ELF binary structure."""
        with open(file_path, "rb") as f:
            magic = f.read(4)
            if magic != self.ELF_MAGIC:
                return {"error": "Not a valid ELF file", "is_elf": False}
            f.seek(0)
            data = f.read()

        result = {"is_elf": True}

        # Try lief first for comprehensive analysis
        try:
            import lief
            binary = lief.parse(file_path)
            if binary is not None:
                result.update(self._analyze_with_lief(binary))
                return result
        except ImportError:
            self.logger.info("lief not available, using manual parsing")
        except Exception as e:
            self.logger.warning("lief failed, falling back to manual: %s", str(e))

        # Manual parsing fallback
        result.update(self._manual_parse(data))
        return result

    def _analyze_with_lief(self, binary) -> Dict[str, Any]:
        """Deep analysis using lief library."""
        import lief

        # Header info
        header = binary.header
        result = {
            "header": {
                "type": str(header.file_type).split(".")[-1],
                "machine": str(header.machine_type).split(".")[-1],
                "entry_point": hex(header.entrypoint),
                "is_pie": binary.is_pie,
                "has_nx": binary.has_nx,
            },
            "sections": [],
            "segments": [],
            "libraries": [],
            "symbols": {"exported": [], "imported": []},
            "warnings": [],
        }

        # Sections
        for section in binary.sections:
            entropy = section.entropy
            result["sections"].append({
                "name": section.name if section.name else "(unnamed)",
                "type": str(section.type).split(".")[-1],
                "size": section.size,
                "offset": hex(section.offset),
                "entropy": round(entropy, 4),
                "entropy_level": self._entropy_level(entropy),
                "flags": str(section.flags_list) if hasattr(section, 'flags_list') else "",
            })

        # Dynamic libraries
        for lib in binary.libraries:
            result["libraries"].append(str(lib))

        # Exported symbols (limit to 200 for performance)
        export_count = 0
        for symbol in binary.exported_symbols:
            if export_count >= 200:
                break
            if symbol.name:
                result["symbols"]["exported"].append(symbol.name)
                export_count += 1

        # Imported symbols (limit to 200)
        import_count = 0
        for symbol in binary.imported_symbols:
            if import_count >= 200:
                break
            if symbol.name:
                result["symbols"]["imported"].append(symbol.name)
                import_count += 1

        # Security checks
        result["security"] = {
            "pie": binary.is_pie,
            "nx": binary.has_nx,
            "relro": str(getattr(binary, 'relro', 'unknown')),
            "canary": any("__stack_chk" in s.name for s in binary.symbols if s.name),
            "stripped": len(list(binary.static_symbols)) < 5,
        }

        # Warnings
        if not binary.has_nx:
            result["warnings"].append("🔴 NX (No-Execute) is disabled - stack is executable")
        if not binary.is_pie:
            result["warnings"].append("🟡 PIE (Position Independent Executable) is disabled")

        # Check for high entropy sections
        for section in result["sections"]:
            if section["entropy"] > 7.0:
                result["warnings"].append(
                    f"🟡 Section '{section['name']}' has very high entropy ({section['entropy']}) - possibly packed/encrypted"
                )

        return result

    def _manual_parse(self, data: bytes) -> Dict[str, Any]:
        """Basic ELF parsing without external libraries."""
        result = {"sections": [], "warnings": []}

        # ELF identification
        ei_class = data[4]   # 1 = 32-bit, 2 = 64-bit
        ei_data = data[5]    # 1 = little-endian, 2 = big-endian
        ei_version = data[6]

        is_64bit = ei_class == 2
        is_little = ei_data == 1
        endian = "<" if is_little else ">"

        result["header"] = {
            "class": "ELF64" if is_64bit else "ELF32",
            "endianness": "Little Endian" if is_little else "Big Endian",
        }

        # Parse ELF header based on class
        if is_64bit:
            # e_type, e_machine, e_version at offsets 16, 18, 20
            e_type = struct.unpack_from(f"{endian}H", data, 16)[0]
            e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
            e_entry = struct.unpack_from(f"{endian}Q", data, 24)[0]
            e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
            e_shentsize = struct.unpack_from(f"{endian}H", data, 58)[0]
            e_shnum = struct.unpack_from(f"{endian}H", data, 60)[0]
            e_shstrndx = struct.unpack_from(f"{endian}H", data, 62)[0]
        else:
            e_type = struct.unpack_from(f"{endian}H", data, 16)[0]
            e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
            e_entry = struct.unpack_from(f"{endian}I", data, 24)[0]
            e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
            e_shentsize = struct.unpack_from(f"{endian}H", data, 46)[0]
            e_shnum = struct.unpack_from(f"{endian}H", data, 48)[0]
            e_shstrndx = struct.unpack_from(f"{endian}H", data, 50)[0]

        result["header"].update({
            "type": self.ET_TYPES.get(e_type, f"Unknown ({e_type})"),
            "machine": self.EM_TYPES.get(e_machine, f"Unknown ({e_machine})"),
            "entry_point": hex(e_entry),
            "section_count": e_shnum,
        })

        self.logger.info(
            "ELF parsed: %s, %s, entry=%s",
            result["header"]["class"],
            result["header"]["machine"],
            result["header"]["entry_point"]
        )

        return result

    def _entropy_level(self, entropy: float) -> str:
        """Classify entropy value."""
        if entropy < 1.0:
            return "very_low"
        elif entropy < 4.0:
            return "low"
        elif entropy < 6.0:
            return "normal"
        elif entropy < 7.0:
            return "high"
        else:
            return "very_high (possibly packed/encrypted)"
