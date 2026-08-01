# ============================================
# MalRes - Hash Calculator
# Computes MD5, SHA1, SHA256 for file identification
# ============================================

import hashlib
from typing import Dict, Any

from backend.app.analyzers.base import BaseAnalyzer


class HashCalculator(BaseAnalyzer):
    """
    Calculate cryptographic hashes for file identification.
    Uses streaming/chunked reading to handle large files without
    loading the entire file into memory.
    """

    name = "hash_calculator"
    description = "Compute MD5, SHA1, SHA256 file hashes"

    # Read files in 8KB chunks for memory efficiency
    CHUNK_SIZE = 8192

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Calculate all hash types simultaneously in a single file read pass.
        
        Returns:
            {
                "md5": "...",
                "sha1": "...",
                "sha256": "...",
            }
        """
        md5_hash = hashlib.md5()
        sha1_hash = hashlib.sha1()
        sha256_hash = hashlib.sha256()

        # Single pass through the file, updating all hashes simultaneously
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(self.CHUNK_SIZE)
                if not chunk:
                    break
                md5_hash.update(chunk)
                sha1_hash.update(chunk)
                sha256_hash.update(chunk)

        result = {
            "md5": md5_hash.hexdigest(),
            "sha1": sha1_hash.hexdigest(),
            "sha256": sha256_hash.hexdigest(),
        }

        self.logger.info(
            "Hashes computed | MD5: %s | SHA256: %s",
            result["md5"], result["sha256"]
        )

        return result
