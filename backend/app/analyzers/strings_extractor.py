# ============================================
# MalRes - String Extractor
# Extract and categorize strings from binary files
# ============================================

import re
from typing import Dict, Any, List, Set

from backend.app.analyzers.base import BaseAnalyzer


class StringsExtractor(BaseAnalyzer):
    """
    Extract readable strings from binary files and categorize them
    into meaningful groups (URLs, IPs, paths, registry keys, etc.).
    Helps identify IOCs (Indicators of Compromise) and behavior patterns.
    """

    name = "strings_extractor"
    description = "Extract and categorize strings from binary files"

    # Minimum string length to extract
    MIN_LENGTH = 4

    # Maximum number of strings to return per category (prevent huge outputs)
    MAX_PER_CATEGORY = 100

    # Regex patterns for categorization
    PATTERNS = {
        "urls": re.compile(
            rb'https?://[\w\-._~:/?#\[\]@!$&\'()*+,;=%]+',
            re.IGNORECASE
        ),
        "ip_addresses": re.compile(
            rb'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ),
        "ipv6_addresses": re.compile(
            rb'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
        ),
        "email_addresses": re.compile(
            rb'[\w.+-]+@[\w-]+\.[\w.-]+',
            re.IGNORECASE
        ),
        "domains": re.compile(
            rb'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|info|biz|ru|cn|tk|xyz|top|pw|cc|io|me|de|uk|fr|jp|br|in|su|onion)\b',
            re.IGNORECASE
        ),
        "windows_paths": re.compile(
            rb'[A-Z]:\\[\w\\. -]+',
            re.IGNORECASE
        ),
        "unix_paths": re.compile(
            rb'/(?:etc|usr|var|tmp|home|root|bin|sbin|opt|dev|proc)/[\w/.-]+'
        ),
        "registry_keys": re.compile(
            rb'(?:HKEY_[\w]+|HKLM|HKCU|HKCR)\\[\w\\.-]+',
            re.IGNORECASE
        ),
        "base64_strings": re.compile(
            rb'(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
        ),
    }

    # Suspicious string patterns that may indicate malicious behavior
    SUSPICIOUS_KEYWORDS = [
        # Anti-analysis
        b"vmware", b"virtualbox", b"sandbox", b"wireshark", b"ollydbg",
        b"ida pro", b"debugger", b"breakpoint",
        # Persistence
        b"CurrentVersion\\Run", b"startup", b"scheduled task",
        b"schtasks", b"at.exe",
        # Privilege escalation
        b"runas", b"admin", b"privilege", b"elevat",
        # Data exfiltration
        b"password", b"passwd", b"credential", b"bitcoin",
        b"wallet", b"cookie", b"token",
        # C2 communication
        b"user-agent", b"POST", b"GET", b"command",
        b"beacon", b"callback", b"c2",
        # Destructive
        b"encrypt", b"decrypt", b"ransom", b"locked",
        b"delete", b"format", b"wipe",
    ]

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Extract all readable strings and categorize them.
        
        Returns:
            {
                "total_strings": 1234,
                "ascii_strings": [...],
                "unicode_strings": [...],
                "categorized": {
                    "urls": [...],
                    "ip_addresses": [...],
                    ...
                },
                "suspicious_strings": [...],
                "statistics": {...}
            }
        """
        with open(file_path, "rb") as f:
            data = f.read()

        # Extract ASCII strings
        ascii_strings = self._extract_ascii(data)

        # Extract Unicode (wide) strings
        unicode_strings = self._extract_unicode(data)

        # Combine all strings for categorization
        all_strings = ascii_strings + unicode_strings

        # Categorize strings
        categorized = self._categorize(data)

        # Find suspicious strings
        suspicious = self._find_suspicious(data, all_strings)

        # Decode base64 strings
        decoded_b64 = self._decode_base64(categorized.get("base64_strings", []))

        # Statistics
        stats = {
            "total_ascii": len(ascii_strings),
            "total_unicode": len(unicode_strings),
            "total_unique": len(set(all_strings)),
            "total_urls": len(categorized.get("urls", [])),
            "total_ips": len(categorized.get("ip_addresses", [])),
            "total_domains": len(categorized.get("domains", [])),
            "total_suspicious": len(suspicious),
        }

        self.logger.info(
            "Extracted %d strings (%d ASCII, %d Unicode) | "
            "Found %d URLs, %d IPs, %d suspicious",
            len(all_strings), stats["total_ascii"], stats["total_unicode"],
            stats["total_urls"], stats["total_ips"], stats["total_suspicious"]
        )

        return {
            "total_strings": len(all_strings),
            "ascii_strings": ascii_strings[:500],    # Limit output size
            "unicode_strings": unicode_strings[:200],
            "categorized": categorized,
            "suspicious_strings": suspicious,
            "decoded_base64": decoded_b64,
            "statistics": stats,
        }

    def _extract_ascii(self, data: bytes) -> List[str]:
        """
        Extract printable ASCII strings from binary data.
        Minimum length defined by MIN_LENGTH.
        """
        pattern = rb'[ -~]{%d,}' % self.MIN_LENGTH
        matches = re.findall(pattern, data)
        return [m.decode("ascii", errors="replace") for m in matches]

    def _extract_unicode(self, data: bytes) -> List[str]:
        """
        Extract Unicode (UTF-16LE) strings from binary data.
        Common in Windows executables where strings are stored as wide chars.
        """
        # Match sequences of printable chars followed by null bytes (UTF-16LE)
        pattern = rb'(?:[ -~]\x00){%d,}' % self.MIN_LENGTH
        matches = re.findall(pattern, data)

        result = []
        for match in matches:
            try:
                decoded = match.decode("utf-16-le", errors="replace").strip()
                if decoded and len(decoded) >= self.MIN_LENGTH:
                    result.append(decoded)
            except Exception:
                continue

        return result

    def _categorize(self, data: bytes) -> Dict[str, List[str]]:
        """Apply all regex patterns to categorize extracted data."""
        categorized = {}

        for category, pattern in self.PATTERNS.items():
            matches = pattern.findall(data)
            # Decode and deduplicate
            decoded = set()
            for match in matches:
                try:
                    decoded.add(match.decode("utf-8", errors="replace"))
                except Exception:
                    continue

            # Limit output
            sorted_matches = sorted(decoded)[:self.MAX_PER_CATEGORY]
            if sorted_matches:
                categorized[category] = sorted_matches

        # Post-process: filter false positive IPs
        if "ip_addresses" in categorized:
            categorized["ip_addresses"] = [
                ip for ip in categorized["ip_addresses"]
                if self._is_valid_ip(ip)
            ]

        return categorized

    def _find_suspicious(self, data: bytes, all_strings: List[str]) -> List[Dict[str, str]]:
        """Find strings matching known suspicious patterns."""
        suspicious = []
        data_lower = data.lower()
        seen = set()

        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword.lower() in data_lower:
                keyword_str = keyword.decode("utf-8", errors="replace")
                if keyword_str.lower() not in seen:
                    seen.add(keyword_str.lower())
                    # Find the full string containing this keyword
                    context = self._find_context(all_strings, keyword_str)
                    suspicious.append({
                        "keyword": keyword_str,
                        "context": context,
                    })

        return suspicious[:self.MAX_PER_CATEGORY]

    def _find_context(self, strings: List[str], keyword: str) -> str:
        """Find the full string containing a keyword for context."""
        keyword_lower = keyword.lower()
        for s in strings:
            if keyword_lower in s.lower():
                return s[:200]  # Limit context length
        return keyword

    def _decode_base64(self, b64_strings: List[str]) -> List[Dict[str, str]]:
        """Attempt to decode base64 strings."""
        import base64
        decoded = []

        for b64 in b64_strings[:20]:  # Limit to 20 attempts
            try:
                raw = base64.b64decode(b64, validate=True)
                # Only include if decoded content is printable
                text = raw.decode("utf-8", errors="replace")
                if any(c.isprintable() for c in text):
                    decoded.append({
                        "encoded": b64[:100],
                        "decoded": text[:200],
                    })
            except Exception:
                continue

        return decoded

    def _is_valid_ip(self, ip: str) -> bool:
        """Basic IP address validation (filter out version numbers etc.)."""
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False
