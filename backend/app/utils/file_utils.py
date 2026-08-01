# ============================================
# MalRes - File Utilities
# Safe file operations for malware handling
# ============================================

import os
import uuid
import shutil
import aiofiles
from pathlib import Path
from typing import Optional

from backend.app.utils.logging_config import get_logger

logger = get_logger("file_utils")


async def save_upload_file(
    file_content: bytes,
    original_filename: str,
    upload_dir: str
) -> tuple[str, str]:
    """
    Save an uploaded file with a UUID-based name for safety.
    
    We never use the original filename to prevent:
    - Path traversal attacks
    - Filename collision
    - Encoding issues
    
    Args:
        file_content: Raw file bytes
        original_filename: Original name (stored in DB only)
        upload_dir: Directory to save files
        
    Returns:
        Tuple of (safe_file_path, uuid_filename)
    """
    # Generate a unique filename with original extension
    file_ext = Path(original_filename).suffix.lower()
    # Only allow safe extensions to be preserved
    safe_extensions = {".exe", ".dll", ".pdf", ".doc", ".docx", ".xls", 
                       ".xlsx", ".ppt", ".pptx", ".js", ".vbs", ".ps1",
                       ".py", ".sh", ".bat", ".cmd", ".elf", ".so",
                       ".zip", ".rar", ".7z", ".tar", ".gz", ".bin",
                       ".scr", ".sys", ".drv", ".msi", ".jar"}
    
    if file_ext not in safe_extensions:
        file_ext = ".sample"  # Generic extension for unknown types
    
    uuid_name = f"{uuid.uuid4().hex}{file_ext}"
    safe_path = os.path.join(upload_dir, uuid_name)

    # Ensure upload directory exists
    Path(upload_dir).mkdir(parents=True, exist_ok=True)

    # Write file asynchronously
    try:
        async with aiofiles.open(safe_path, "wb") as f:
            await f.write(file_content)
        
        file_size = len(file_content)
        logger.info(
            "File saved: %s (%s bytes) | Original: %s",
            uuid_name, file_size, original_filename
        )
        return safe_path, uuid_name
    except Exception as e:
        logger.error("Failed to save file %s: %s", original_filename, str(e))
        raise


def secure_delete(file_path: str) -> bool:
    """
    Securely delete a file by overwriting with zeros before removal.
    Prevents file recovery of potentially malicious samples.
    
    Args:
        file_path: Path to file to delete
        
    Returns:
        True if successfully deleted, False otherwise
    """
    try:
        if not os.path.exists(file_path):
            logger.warning("File not found for deletion: %s", file_path)
            return False

        file_size = os.path.getsize(file_path)

        # Overwrite file content with zeros (basic secure delete)
        with open(file_path, "wb") as f:
            f.write(b"\x00" * file_size)
            f.flush()
            os.fsync(f.fileno())

        # Remove the file
        os.remove(file_path)
        logger.info("Securely deleted file: %s (%s bytes)", file_path, file_size)
        return True

    except PermissionError:
        logger.error("Permission denied when deleting: %s", file_path)
        return False
    except Exception as e:
        logger.error("Failed to securely delete %s: %s", file_path, str(e))
        # Fallback: try normal delete
        try:
            os.remove(file_path)
            return True
        except Exception:
            return False


def get_file_size(file_path: str) -> int:
    """Get file size in bytes."""
    try:
        return os.path.getsize(file_path)
    except OSError:
        return 0


def format_file_size(size_bytes: int) -> str:
    """
    Convert bytes to human-readable format.
    
    Examples:
        format_file_size(1024) -> "1.00 KB"
        format_file_size(1048576) -> "1.00 MB"
    """
    if size_bytes == 0:
        return "0 B"
    
    units = ["B", "KB", "MB", "GB"]
    size = float(size_bytes)
    
    for unit in units:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    
    return f"{size:.2f} TB"


def cleanup_upload_dir(upload_dir: str, max_age_hours: int = 24) -> int:
    """
    Remove files older than max_age_hours from upload directory.
    Called periodically or on startup.
    
    Returns:
        Number of files removed
    """
    import time
    
    removed = 0
    cutoff = time.time() - (max_age_hours * 3600)

    try:
        for filename in os.listdir(upload_dir):
            file_path = os.path.join(upload_dir, filename)
            if os.path.isfile(file_path):
                if os.path.getmtime(file_path) < cutoff:
                    secure_delete(file_path)
                    removed += 1
        
        if removed > 0:
            logger.info("Cleaned up %d old files from upload directory", removed)
    except Exception as e:
        logger.error("Upload directory cleanup failed: %s", str(e))

    return removed
