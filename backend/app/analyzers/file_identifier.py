# ============================================
# MalRes - File Type Identifier
# Detect file format using magic bytes
# ============================================

import os
from typing import Dict, Any

from backend.app.analyzers.base import BaseAnalyzer


class FileIdentifier(BaseAnalyzer):
    """
    Identify file type using magic bytes (file signatures).
    Does NOT rely on file extension - checks actual content.
    """

    name = "file_identifier"
    description = "Identify file type using magic bytes"

    # Magic byte signatures -> (type, description)
    SIGNATURES = {
        # Executables
        b"MZ": ("PE", "Windows Portable Executable"),
        b"\x7fELF": ("ELF", "Linux ELF Executable"),
        b"\xfe\xed\xfa\xce": ("Mach-O", "macOS Mach-O (32-bit)"),
        b"\xfe\xed\xfa\xcf": ("Mach-O", "macOS Mach-O (64-bit)"),
        b"\xca\xfe\xba\xbe": ("Mach-O", "macOS Universal Binary"),
        b"\xce\xfa\xed\xfe": ("Mach-O", "macOS Mach-O (32-bit, reversed)"),
        b"\xcf\xfa\xed\xfe": ("Mach-O", "macOS Mach-O (64-bit, reversed)"),

        # Documents
        b"%PDF": ("PDF", "PDF Document"),
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": ("Office", "Microsoft Office Document (OLE2)"),
        b"PK\x03\x04": ("Archive/Office", "ZIP Archive or Office Open XML"),

        # Archives
        b"Rar!\x1a\x07": ("Archive", "RAR Archive"),
        b"\x1f\x8b": ("Archive", "GZIP Archive"),
        b"7z\xbc\xaf\x27\x1c": ("Archive", "7-Zip Archive"),
        b"BZ": ("Archive", "BZIP2 Archive"),

        # Java
        b"\xca\xfe\xba\xbe": ("Java", "Java Class File"),

        # Images (usually benign, but can contain steganography)
        b"\x89PNG": ("Image", "PNG Image"),
        b"\xff\xd8\xff": ("Image", "JPEG Image"),
        b"GIF8": ("Image", "GIF Image"),

        # Scripts (checked by content analysis below)
    }

    # Script detection patterns (checked in file content)
    SCRIPT_PATTERNS = [
        (b"#!/", "Script", "Unix Shell Script"),
        (b"#!python", "Script", "Python Script"),
        (b"#!perl", "Script", "Perl Script"),
        (b"@echo off", "Script", "Windows Batch Script"),
        (b"powershell", "Script", "PowerShell Script"),
        (b"<script", "Script", "JavaScript/HTML"),
        (b"<?php", "Script", "PHP Script"),
        (b"import ", "Script", "Python Script"),
        (b"function ", "Script", "JavaScript"),
        (b"Sub ", "Script", "VBScript/VBA"),
    ]

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Identify file type by reading magic bytes and content patterns.
        
        Returns:
            {
                "file_type": "PE",
                "description": "Windows Portable Executable",
                "mime_type": "application/x-dosexec",
                "extension": ".exe",
                "file_size": 12345,
                "is_executable": true,
                "warning": "⚠️ This is an executable file..."
            }
        """
        file_size = os.path.getsize(file_path)

        # Read first 8KB for signature detection
        with open(file_path, "rb") as f:
            header = f.read(8192)

        file_type = "Unknown"
        description = "Unknown file type"

        # Check magic byte signatures (longest match first)
        for signature, (ftype, desc) in sorted(
            self.SIGNATURES.items(), 
            key=lambda x: len(x[0]), 
            reverse=True
        ):
            if header[:len(signature)] == signature:
                file_type = ftype
                description = desc
                break

        # If still unknown, check for script patterns
        if file_type == "Unknown":
            header_lower = header[:2048].lower()
            for pattern, ftype, desc in self.SCRIPT_PATTERNS:
                if pattern.lower() in header_lower:
                    file_type = ftype
                    description = desc
                    break

        # Determine MIME type
        mime_type = self._get_mime_type(file_type)
        
        # Check if file is executable
        is_executable = file_type in ("PE", "ELF", "Mach-O", "Script")

        # Generate safety warning for dangerous file types
        warning = None
        if is_executable:
            warning = (
                f"⚠️ WARNING: This file is a {description}. "
                f"DO NOT execute this file outside of an isolated sandbox environment."
            )

        result = {
            "file_type": file_type,
            "description": description,
            "mime_type": mime_type,
            "file_size": file_size,
            "file_size_human": self._format_size(file_size),
            "is_executable": is_executable,
            "warning": warning,
        }

        self.logger.info("File identified: %s (%s)", file_type, description)
        return result

    def _get_mime_type(self, file_type: str) -> str:
        """Map file type to MIME type."""
        mime_map = {
            "PE": "application/x-dosexec",
            "ELF": "application/x-executable",
            "Mach-O": "application/x-mach-binary",
            "PDF": "application/pdf",
            "Office": "application/msword",
            "Archive": "application/zip",
            "Archive/Office": "application/zip",
            "Script": "text/plain",
            "Image": "image/unknown",
            "Java": "application/java-archive",
        }
        return mime_map.get(file_type, "application/octet-stream")

    def _format_size(self, size_bytes: int) -> str:
        """Convert bytes to human-readable format."""
        for unit in ["B", "KB", "MB", "GB"]:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} TB"
