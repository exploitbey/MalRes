# ============================================
# MalRes - YARA Scanner
# Scan files against YARA rule sets
# ============================================

import os
from typing import Dict, Any, List, Optional
from pathlib import Path

from backend.app.analyzers.base import BaseAnalyzer
from backend.app.config import settings


class YaraScanner(BaseAnalyzer):
    """
    Scan files against YARA rules for malware signature detection.
    Supports built-in rules and user-provided custom rules.
    
    YARA rules are loaded from the configured rules directory,
    compiled once, and cached for performance.
    """

    name = "yara_scanner"
    description = "Scan files against YARA malware signatures"

    def __init__(self):
        super().__init__()
        self._compiled_rules = None

    def _load_rules(self, rules_dir: Optional[str] = None):
        """
        Load and compile all YARA rules from the rules directory.
        Rules are compiled once and cached for subsequent scans.
        """
        try:
            import yara
        except ImportError:
            self.logger.warning("yara-python not installed. YARA scanning disabled.")
            return None

        rules_path = rules_dir or settings.YARA_RULES_DIR

        if not os.path.exists(rules_path):
            self.logger.warning("YARA rules directory not found: %s", rules_path)
            return None

        # Collect all .yar and .yara files
        rule_files = {}
        for root, _, files in os.walk(rules_path):
            for filename in files:
                if filename.endswith((".yar", ".yara")):
                    filepath = os.path.join(root, filename)
                    # Use relative path as namespace
                    namespace = os.path.relpath(filepath, rules_path).replace(os.sep, "_").replace(".", "_")
                    rule_files[namespace] = filepath

        if not rule_files:
            self.logger.warning("No YARA rule files found in: %s", rules_path)
            return None

        # Compile all rules
        try:
            compiled = yara.compile(filepaths=rule_files)
            self.logger.info(
                "Compiled %d YARA rule files from: %s",
                len(rule_files), rules_path
            )
            return compiled
        except yara.SyntaxError as e:
            self.logger.error("YARA syntax error: %s", str(e))
            # Try compiling rules one by one to find the bad one
            return self._compile_individually(rule_files)
        except Exception as e:
            self.logger.error("Failed to compile YARA rules: %s", str(e))
            return None

    def _compile_individually(self, rule_files: Dict[str, str]):
        """
        Compile rules one by one, skipping bad ones.
        Helps identify broken rule files without failing entirely.
        """
        try:
            import yara
        except ImportError:
            return None

        good_rules = {}
        for namespace, filepath in rule_files.items():
            try:
                yara.compile(filepath=filepath)
                good_rules[namespace] = filepath
            except Exception as e:
                self.logger.warning(
                    "Skipping broken YARA rule: %s - %s",
                    filepath, str(e)
                )

        if good_rules:
            try:
                return yara.compile(filepaths=good_rules)
            except Exception:
                return None
        return None

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Scan a file against all loaded YARA rules.
        
        Returns:
            {
                "matches": [
                    {
                        "rule": "Trojan_Generic",
                        "namespace": "malware_common",
                        "tags": ["trojan", "windows"],
                        "meta": {"author": "...", "description": "..."},
                        "strings": [
                            {"offset": 1234, "identifier": "$s1", "data": "..."}
                        ]
                    }
                ],
                "total_matches": 3,
                "rules_loaded": 150,
                "scan_completed": true
            }
        """
        try:
            import yara
        except ImportError:
            return {
                "matches": [],
                "total_matches": 0,
                "rules_loaded": 0,
                "scan_completed": False,
                "error": "yara-python not installed. Install with: pip install yara-python"
            }

        # Load rules (cached after first load)
        if self._compiled_rules is None:
            self._compiled_rules = self._load_rules()

        if self._compiled_rules is None:
            return {
                "matches": [],
                "total_matches": 0,
                "rules_loaded": 0,
                "scan_completed": False,
                "error": "No YARA rules available"
            }

        # Perform the scan
        try:
            matches = self._compiled_rules.match(
                file_path,
                timeout=60  # 60 second timeout
            )
        except yara.TimeoutError:
            self.logger.warning("YARA scan timed out for: %s", file_path)
            return {
                "matches": [],
                "total_matches": 0,
                "scan_completed": False,
                "error": "YARA scan timed out (>60s)"
            }
        except Exception as e:
            self.logger.error("YARA scan error: %s", str(e))
            return {
                "matches": [],
                "total_matches": 0,
                "scan_completed": False,
                "error": str(e)
            }

        # Format results
        formatted_matches = []
        for match in matches:
            match_data = {
                "rule": match.rule,
                "namespace": match.namespace,
                "tags": list(match.tags) if match.tags else [],
                "meta": dict(match.meta) if match.meta else {},
                "strings": [],
            }

            # Extract matched strings (limit to 50 per rule)
            for i, string_match in enumerate(match.strings):
                if i >= 50:
                    break
                for instance in string_match.instances:
                    match_data["strings"].append({
                        "offset": instance.offset,
                        "identifier": string_match.identifier,
                        "data": instance.matched_data[:100].hex() if instance.matched_data else "",
                    })

            formatted_matches.append(match_data)

        self.logger.info(
            "YARA scan complete: %d matches found",
            len(formatted_matches)
        )

        return {
            "matches": formatted_matches,
            "total_matches": len(formatted_matches),
            "scan_completed": True,
        }
