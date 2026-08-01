# ============================================
# MalRes - Security Utilities
# Input validation and security hardening
# ============================================

import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Optional

from backend.app.utils.logging_config import get_logger

logger = get_logger("security")


def sanitize_filename(filename: str) -> str:
    """
    Sanitize a filename to prevent path traversal and injection attacks.
    
    Removes:
    - Directory separators (/ and \\)
    - Null bytes
    - Control characters
    - Leading dots (hidden files)
    - Windows reserved names (CON, PRN, AUX, etc.)
    
    Args:
        filename: Original filename from user input
        
    Returns:
        Sanitized filename safe for storage
    """
    if not filename:
        return "unnamed_sample"

    # Remove null bytes
    filename = filename.replace("\x00", "")

    # Remove directory separators - prevent path traversal
    filename = filename.replace("/", "_").replace("\\", "_")

    # Remove control characters
    filename = re.sub(r'[\x00-\x1f\x7f]', '', filename)

    # Remove leading dots (hidden files on Unix)
    filename = filename.lstrip(".")

    # Windows reserved names
    windows_reserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    }
    name_without_ext = Path(filename).stem.upper()
    if name_without_ext in windows_reserved:
        filename = f"__{filename}"

    # Limit filename length
    if len(filename) > 200:
        ext = Path(filename).suffix
        filename = filename[:200 - len(ext)] + ext

    # If nothing remains after sanitization
    if not filename or filename.isspace():
        filename = "unnamed_sample"

    return filename


def validate_file_path(file_path: str, allowed_dir: str) -> bool:
    """
    Validate that a file path is within the allowed directory.
    Prevents path traversal attacks (../../etc/passwd).
    
    Args:
        file_path: Path to validate
        allowed_dir: Base directory that file must be within
        
    Returns:
        True if path is safe, False otherwise
    """
    try:
        # Resolve to absolute paths (resolves symlinks and ../)
        real_file = os.path.realpath(file_path)
        real_dir = os.path.realpath(allowed_dir)

        # Check if file is within allowed directory
        is_safe = real_file.startswith(real_dir + os.sep) or real_file == real_dir
        
        if not is_safe:
            logger.warning(
                "PATH TRAVERSAL ATTEMPT BLOCKED | Requested: %s | Resolved: %s | Allowed: %s",
                file_path, real_file, real_dir
            )
        
        return is_safe
    except Exception as e:
        logger.error("Path validation error: %s", str(e))
        return False


def validate_file_size(file_size: int, max_size_bytes: int) -> bool:
    """
    Check if file size is within acceptable limits.
    
    Args:
        file_size: Size of file in bytes
        max_size_bytes: Maximum allowed size in bytes
        
    Returns:
        True if within limit
    """
    if file_size <= 0:
        logger.warning("Invalid file size: %d bytes", file_size)
        return False
    
    if file_size > max_size_bytes:
        logger.warning(
            "File too large: %d bytes (max: %d bytes)",
            file_size, max_size_bytes
        )
        return False
    
    return True


# Dangerous file signatures that need extra warnings
DANGEROUS_SIGNATURES = {
    b"MZ": "Windows Executable (PE)",
    b"\x7fELF": "Linux Executable (ELF)",
    b"\xfe\xed\xfa\xce": "macOS Executable (Mach-O 32-bit)",
    b"\xfe\xed\xfa\xcf": "macOS Executable (Mach-O 64-bit)",
    b"\xca\xfe\xba\xbe": "macOS Universal Binary",
}


def check_dangerous_file(file_content: bytes) -> Optional[str]:
    """
    Check if file content starts with a known dangerous signature.
    Used to show warnings to the user.
    
    Args:
        file_content: First bytes of the file
        
    Returns:
        Warning message if dangerous, None otherwise
    """
    for signature, description in DANGEROUS_SIGNATURES.items():
        if file_content[:len(signature)] == signature:
            return (
                f"⚠️ WARNING: This file is a {description}. "
                f"DO NOT execute this file outside of an isolated sandbox environment. "
                f"Use a virtual machine or Docker container for dynamic analysis."
            )
    return None
