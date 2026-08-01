# ============================================
# MalRes - PE Analyzer
# Deep analysis of Windows Portable Executables
# ============================================

import math
import struct
from datetime import datetime
from typing import Dict, Any, List, Optional
from collections import Counter

from backend.app.analyzers.base import BaseAnalyzer


class PEAnalyzer(BaseAnalyzer):
    """
    Comprehensive PE (Portable Executable) file analyzer.
    Extracts headers, sections, imports, exports, and detects
    suspicious characteristics like packers and anti-debug techniques.
    """

    name = "pe_analyzer"
    description = "Analyze Windows PE file structure and characteristics"

    # Suspicious imports that commonly appear in malware
    SUSPICIOUS_IMPORTS = {
        # Process injection
        "VirtualAllocEx": "Process Injection",
        "WriteProcessMemory": "Process Injection",
        "CreateRemoteThread": "Process Injection",
        "NtUnmapViewOfSection": "Process Hollowing",
        "QueueUserAPC": "APC Injection",

        # Code execution
        "ShellExecuteA": "Command Execution",
        "ShellExecuteW": "Command Execution",
        "WinExec": "Command Execution",
        "CreateProcessA": "Process Creation",
        "CreateProcessW": "Process Creation",

        # Keylogging / Hooking
        "SetWindowsHookExA": "Hooking / Keylogging",
        "SetWindowsHookExW": "Hooking / Keylogging",
        "GetAsyncKeyState": "Keylogging",
        "GetKeyState": "Keylogging",

        # Privilege Escalation
        "AdjustTokenPrivileges": "Privilege Escalation",
        "OpenProcessToken": "Token Manipulation",

        # Persistence
        "RegSetValueExA": "Registry Modification",
        "RegSetValueExW": "Registry Modification",
        "RegCreateKeyExA": "Registry Modification",

        # Anti-debug / Anti-analysis
        "IsDebuggerPresent": "Anti-Debug",
        "CheckRemoteDebuggerPresent": "Anti-Debug",
        "NtQueryInformationProcess": "Anti-Debug",
        "OutputDebugStringA": "Anti-Debug",

        # Network
        "URLDownloadToFileA": "Download Payload",
        "URLDownloadToFileW": "Download Payload",
        "InternetOpenA": "Network Communication",
        "InternetOpenUrlA": "Network Communication",
        "HttpSendRequestA": "HTTP Communication",
        "WSAStartup": "Socket Communication",

        # Crypto
        "CryptEncrypt": "Encryption",
        "CryptDecrypt": "Decryption",
        "CryptAcquireContextA": "Crypto API Usage",

        # File operations
        "DeleteFileA": "File Deletion",
        "DeleteFileW": "File Deletion",
        "MoveFileA": "File Manipulation",
    }

    # Known packer signatures (section names + characteristics)
    PACKER_SIGNATURES = {
        "UPX0": "UPX",
        "UPX1": "UPX",
        "UPX2": "UPX",
        ".aspack": "ASPack",
        ".adata": "ASPack",
        "ASPack": "ASPack",
        ".themida": "Themida",
        ".vmp0": "VMProtect",
        ".vmp1": "VMProtect",
        "VProtect": "VMProtect",
        ".petite": "Petite",
        "PEtite": "Petite",
        ".MPRESS1": "MPRESS",
        ".MPRESS2": "MPRESS",
        "MEW": "MEW",
        ".nsp0": "NsPack",
        ".nsp1": "NsPack",
        "nPack": "nPack",
        ".enigma1": "Enigma Protector",
        ".enigma2": "Enigma Protector",
    }

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Perform comprehensive PE analysis.
        
        Returns dict with: headers, sections, imports, exports,
        suspicious findings, packer detection, timestamps.
        """
        try:
            import pefile
        except ImportError:
            self.logger.error("pefile library not installed")
            return {"error": "pefile library not installed. Run: pip install pefile"}

        try:
            pe = pefile.PE(file_path)
        except pefile.PEFormatError as e:
            self.logger.info("Not a valid PE file: %s", str(e))
            return {"error": f"Not a valid PE file: {str(e)}", "is_pe": False}

        result = {
            "is_pe": True,
            "headers": self._parse_headers(pe),
            "sections": self._parse_sections(pe),
            "imports": self._parse_imports(pe),
            "exports": self._parse_exports(pe),
            "suspicious_imports": self._find_suspicious_imports(pe),
            "packer_detection": self._detect_packer(pe),
            "tls_callbacks": self._check_tls(pe),
            "compile_time": self._get_compile_time(pe),
            "warnings": [],
        }

        # Generate warnings based on findings
        result["warnings"] = self._generate_warnings(result)

        pe.close()
        return result

    def _parse_headers(self, pe) -> Dict[str, Any]:
        """Extract key PE header information."""
        headers = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "machine_type": self._get_machine_type(pe.FILE_HEADER.Machine),
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "characteristics": hex(pe.FILE_HEADER.Characteristics),
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "is_exe": bool(pe.FILE_HEADER.Characteristics & 0x0002),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "subsystem_name": self._get_subsystem_name(pe.OPTIONAL_HEADER.Subsystem),
        }

        # Check for ASLR, DEP, SEH
        if hasattr(pe.OPTIONAL_HEADER, "DllCharacteristics"):
            dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
            headers["security_features"] = {
                "aslr": bool(dll_chars & 0x0040),
                "dep": bool(dll_chars & 0x0100),
                "seh": not bool(dll_chars & 0x0400),
                "cfg": bool(dll_chars & 0x4000),
            }

        return headers

    def _parse_sections(self, pe) -> List[Dict[str, Any]]:
        """Parse all PE sections with entropy calculation."""
        sections = []
        for section in pe.sections:
            try:
                name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
            except Exception:
                name = str(section.Name)

            entropy = section.get_entropy()
            raw_size = section.SizeOfRawData
            virtual_size = section.Misc_VirtualSize

            sections.append({
                "name": name,
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": virtual_size,
                "raw_size": raw_size,
                "entropy": round(entropy, 4),
                "entropy_level": self._entropy_level(entropy),
                "characteristics": hex(section.Characteristics),
                "is_executable": bool(section.Characteristics & 0x20000000),
                "is_writable": bool(section.Characteristics & 0x80000000),
                "is_readable": bool(section.Characteristics & 0x40000000),
                "size_ratio": round(virtual_size / max(raw_size, 1), 2),
            })

        return sections

    def _parse_imports(self, pe) -> List[Dict[str, Any]]:
        """Extract import table: DLLs and their functions."""
        imports = []

        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return imports

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            try:
                dll_name = entry.dll.decode("utf-8", errors="replace")
            except Exception:
                dll_name = str(entry.dll)

            functions = []
            for imp in entry.imports:
                if imp.name:
                    try:
                        func_name = imp.name.decode("utf-8", errors="replace")
                    except Exception:
                        func_name = str(imp.name)
                else:
                    func_name = f"Ordinal_{imp.ordinal}"
                functions.append(func_name)

            imports.append({
                "dll": dll_name,
                "functions": functions,
                "count": len(functions),
            })

        return imports

    def _parse_exports(self, pe) -> List[str]:
        """Extract exported function names."""
        exports = []

        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            return exports

        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                try:
                    exports.append(exp.name.decode("utf-8", errors="replace"))
                except Exception:
                    exports.append(str(exp.name))

        return exports

    def _find_suspicious_imports(self, pe) -> List[Dict[str, str]]:
        """Flag imports commonly associated with malicious behavior."""
        suspicious = []

        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return suspicious

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    try:
                        func_name = imp.name.decode("utf-8", errors="replace")
                    except Exception:
                        continue

                    if func_name in self.SUSPICIOUS_IMPORTS:
                        try:
                            dll_name = entry.dll.decode("utf-8", errors="replace")
                        except Exception:
                            dll_name = "unknown"
                        suspicious.append({
                            "function": func_name,
                            "dll": dll_name,
                            "category": self.SUSPICIOUS_IMPORTS[func_name],
                        })

        return suspicious

    def _detect_packer(self, pe) -> Dict[str, Any]:
        """Detect known packers/protectors based on section names and characteristics."""
        detected_packers = set()

        for section in pe.sections:
            try:
                name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
            except Exception:
                continue

            for sig, packer in self.PACKER_SIGNATURES.items():
                if sig in name:
                    detected_packers.add(packer)

        # Additional packer heuristics
        high_entropy_sections = sum(
            1 for s in pe.sections if s.get_entropy() > 7.0
        )
        total_sections = len(pe.sections)
        
        is_likely_packed = (
            len(detected_packers) > 0 or
            (high_entropy_sections > 0 and high_entropy_sections >= total_sections * 0.5)
        )

        return {
            "is_packed": is_likely_packed,
            "detected_packers": list(detected_packers),
            "high_entropy_sections": high_entropy_sections,
            "confidence": "high" if detected_packers else ("medium" if is_likely_packed else "low"),
        }

    def _check_tls(self, pe) -> Dict[str, Any]:
        """Check for TLS (Thread Local Storage) callbacks - often used by malware."""
        has_tls = hasattr(pe, "DIRECTORY_ENTRY_TLS")
        callbacks = []

        if has_tls:
            tls = pe.DIRECTORY_ENTRY_TLS
            if hasattr(tls.struct, "AddressOfCallBacks"):
                callback_addr = tls.struct.AddressOfCallBacks
                if callback_addr:
                    callbacks.append(hex(callback_addr))

        return {
            "has_tls_callbacks": has_tls and len(callbacks) > 0,
            "callbacks": callbacks,
            "warning": "TLS callbacks detected - may execute code before main entry point" if callbacks else None,
        }

    def _get_compile_time(self, pe) -> Dict[str, Any]:
        """Extract and analyze compile timestamp."""
        timestamp = pe.FILE_HEADER.TimeDateStamp
        try:
            compile_date = datetime.utcfromtimestamp(timestamp)
            is_future = compile_date > datetime.utcnow()
            is_very_old = compile_date.year < 2000

            return {
                "timestamp": timestamp,
                "date": compile_date.isoformat(),
                "is_suspicious": is_future or is_very_old,
                "note": (
                    "Future timestamp - likely forged" if is_future
                    else "Very old timestamp - possibly forged" if is_very_old
                    else None
                ),
            }
        except (ValueError, OSError):
            return {
                "timestamp": timestamp,
                "date": None,
                "is_suspicious": True,
                "note": "Invalid timestamp value",
            }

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

    def _get_machine_type(self, machine: int) -> str:
        """Convert machine constant to human-readable string."""
        types = {
            0x014c: "x86 (32-bit)",
            0x8664: "x64 (64-bit)",
            0x01c0: "ARM",
            0xaa64: "ARM64",
            0x0200: "IA64 (Itanium)",
        }
        return types.get(machine, f"Unknown (0x{machine:04x})")

    def _get_subsystem_name(self, subsystem: int) -> str:
        """Convert subsystem constant to name."""
        names = {
            0: "Unknown",
            1: "Native",
            2: "Windows GUI",
            3: "Windows Console (CUI)",
            5: "OS/2 Console",
            7: "POSIX Console",
            9: "Windows CE",
            10: "EFI Application",
            11: "EFI Boot Service Driver",
            12: "EFI Runtime Driver",
            13: "EFI ROM Image",
            14: "Xbox",
            16: "Windows Boot Application",
        }
        return names.get(subsystem, f"Unknown ({subsystem})")

    def _generate_warnings(self, result: Dict[str, Any]) -> List[str]:
        """Generate human-readable warnings based on analysis."""
        warnings = []

        if result["packer_detection"]["is_packed"]:
            packers = result["packer_detection"]["detected_packers"]
            if packers:
                warnings.append(f"🔴 Packed/protected binary detected: {', '.join(packers)}")
            else:
                warnings.append("🟡 Binary has high entropy sections - possibly packed")

        if result["suspicious_imports"]:
            categories = set(i["category"] for i in result["suspicious_imports"])
            warnings.append(f"🔴 Suspicious imports detected: {', '.join(categories)}")

        if result["tls_callbacks"]["has_tls_callbacks"]:
            warnings.append("🟡 TLS callbacks present - code may run before entry point")

        if result["compile_time"].get("is_suspicious"):
            warnings.append(f"🟡 Suspicious compile time: {result['compile_time'].get('note')}")

        # Check for executable + writable sections
        for section in result["sections"]:
            if section["is_executable"] and section["is_writable"]:
                warnings.append(
                    f"🔴 Section '{section['name']}' is both writable and executable"
                )

        return warnings
