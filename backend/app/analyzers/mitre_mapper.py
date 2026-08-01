# ============================================
# MalRes - MITRE ATT&CK Mapper
# Map observed behaviors to MITRE techniques
# ============================================

import json
import os
from typing import Dict, Any, List, Set

from backend.app.analyzers.base import BaseAnalyzer


class MitreMapper(BaseAnalyzer):
    """
    Map detected behaviors (imports, strings, YARA matches) to 
    MITRE ATT&CK framework techniques.
    
    Uses a static mapping database of Windows API calls and
    behavioral indicators to MITRE technique IDs.
    """

    name = "mitre_mapper"
    description = "Map behaviors to MITRE ATT&CK techniques"

    # Import-to-technique mapping
    # Format: "API_Function": ("TechniqueID", "Technique Name", "Tactic")
    IMPORT_MAPPINGS = {
        # T1055 - Process Injection
        "VirtualAllocEx": ("T1055", "Process Injection", "Defense Evasion"),
        "WriteProcessMemory": ("T1055", "Process Injection", "Defense Evasion"),
        "CreateRemoteThread": ("T1055.001", "Dynamic-link Library Injection", "Defense Evasion"),
        "NtUnmapViewOfSection": ("T1055.012", "Process Hollowing", "Defense Evasion"),
        "QueueUserAPC": ("T1055.004", "Asynchronous Procedure Call", "Defense Evasion"),
        "SetThreadContext": ("T1055.012", "Process Hollowing", "Defense Evasion"),

        # T1059 - Command and Scripting Interpreter
        "ShellExecuteA": ("T1059", "Command and Scripting Interpreter", "Execution"),
        "ShellExecuteW": ("T1059", "Command and Scripting Interpreter", "Execution"),
        "WinExec": ("T1059", "Command and Scripting Interpreter", "Execution"),
        "CreateProcessA": ("T1059", "Command and Scripting Interpreter", "Execution"),
        "CreateProcessW": ("T1059", "Command and Scripting Interpreter", "Execution"),
        "system": ("T1059", "Command and Scripting Interpreter", "Execution"),

        # T1056 - Input Capture
        "SetWindowsHookExA": ("T1056.001", "Keylogging", "Collection"),
        "SetWindowsHookExW": ("T1056.001", "Keylogging", "Collection"),
        "GetAsyncKeyState": ("T1056.001", "Keylogging", "Collection"),
        "GetKeyState": ("T1056.001", "Keylogging", "Collection"),
        "GetKeyboardState": ("T1056.001", "Keylogging", "Collection"),

        # T1547 - Boot or Logon Autostart Execution
        "RegSetValueExA": ("T1547.001", "Registry Run Keys", "Persistence"),
        "RegSetValueExW": ("T1547.001", "Registry Run Keys", "Persistence"),
        "RegCreateKeyExA": ("T1547.001", "Registry Run Keys", "Persistence"),
        "RegCreateKeyExW": ("T1547.001", "Registry Run Keys", "Persistence"),

        # T1134 - Access Token Manipulation
        "AdjustTokenPrivileges": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
        "OpenProcessToken": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
        "DuplicateToken": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
        "ImpersonateLoggedOnUser": ("T1134.001", "Token Impersonation", "Privilege Escalation"),

        # T1497 - Virtualization/Sandbox Evasion
        "IsDebuggerPresent": ("T1497.001", "System Checks", "Defense Evasion"),
        "CheckRemoteDebuggerPresent": ("T1497.001", "System Checks", "Defense Evasion"),
        "NtQueryInformationProcess": ("T1497.001", "System Checks", "Defense Evasion"),
        "GetTickCount": ("T1497.003", "Time Based Evasion", "Defense Evasion"),

        # T1071 - Application Layer Protocol
        "InternetOpenA": ("T1071.001", "Web Protocols", "Command and Control"),
        "InternetOpenW": ("T1071.001", "Web Protocols", "Command and Control"),
        "InternetOpenUrlA": ("T1071.001", "Web Protocols", "Command and Control"),
        "HttpSendRequestA": ("T1071.001", "Web Protocols", "Command and Control"),
        "HttpSendRequestW": ("T1071.001", "Web Protocols", "Command and Control"),
        "URLDownloadToFileA": ("T1105", "Ingress Tool Transfer", "Command and Control"),
        "URLDownloadToFileW": ("T1105", "Ingress Tool Transfer", "Command and Control"),

        # T1070 - Indicator Removal
        "DeleteFileA": ("T1070.004", "File Deletion", "Defense Evasion"),
        "DeleteFileW": ("T1070.004", "File Deletion", "Defense Evasion"),

        # T1027 - Obfuscated Files or Information
        "CryptEncrypt": ("T1027", "Obfuscated Files or Information", "Defense Evasion"),
        "CryptDecrypt": ("T1027", "Obfuscated Files or Information", "Defense Evasion"),

        # T1082 - System Information Discovery
        "GetSystemInfo": ("T1082", "System Information Discovery", "Discovery"),
        "GetComputerNameA": ("T1082", "System Information Discovery", "Discovery"),
        "GetVersionExA": ("T1082", "System Information Discovery", "Discovery"),

        # T1083 - File and Directory Discovery
        "FindFirstFileA": ("T1083", "File and Directory Discovery", "Discovery"),
        "FindNextFileA": ("T1083", "File and Directory Discovery", "Discovery"),

        # T1057 - Process Discovery
        "CreateToolhelp32Snapshot": ("T1057", "Process Discovery", "Discovery"),
        "Process32First": ("T1057", "Process Discovery", "Discovery"),
        "Process32Next": ("T1057", "Process Discovery", "Discovery"),
        "EnumProcesses": ("T1057", "Process Discovery", "Discovery"),

        # T1005 - Data from Local System
        "ReadFile": ("T1005", "Data from Local System", "Collection"),

        # T1041 - Exfiltration Over C2 Channel
        "send": ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
        "WSASend": ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),

        # T1490 - Inhibit System Recovery
        "GetVolumeInformationA": ("T1490", "Inhibit System Recovery", "Impact"),
    }

    # String-based behavior mapping
    STRING_MAPPINGS = {
        "CurrentVersion\\Run": ("T1547.001", "Registry Run Keys", "Persistence"),
        "schtasks": ("T1053.005", "Scheduled Task", "Persistence"),
        "at.exe": ("T1053.002", "At", "Persistence"),
        "net user": ("T1136.001", "Local Account", "Persistence"),
        "net localgroup": ("T1136.001", "Local Account", "Persistence"),
        "cmd.exe /c": ("T1059.003", "Windows Command Shell", "Execution"),
        "powershell": ("T1059.001", "PowerShell", "Execution"),
        "wscript": ("T1059.005", "Visual Basic", "Execution"),
        "cscript": ("T1059.005", "Visual Basic", "Execution"),
        "mimikatz": ("T1003", "OS Credential Dumping", "Credential Access"),
        "sekurlsa": ("T1003.001", "LSASS Memory", "Credential Access"),
        "\\AppData\\": ("T1074.001", "Local Data Staging", "Collection"),
        "\\Temp\\": ("T1074.001", "Local Data Staging", "Collection"),
        "bitcoin": ("T1496", "Resource Hijacking", "Impact"),
        "monero": ("T1496", "Resource Hijacking", "Impact"),
        "xmrig": ("T1496", "Resource Hijacking", "Impact"),
        "stratum+tcp": ("T1496", "Resource Hijacking", "Impact"),
        "ransom": ("T1486", "Data Encrypted for Impact", "Impact"),
        "encrypted": ("T1486", "Data Encrypted for Impact", "Impact"),
        "your files": ("T1486", "Data Encrypted for Impact", "Impact"),
    }

    async def analyze(self, file_path: str, analysis_context: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Map detected behaviors to MITRE ATT&CK techniques.
        
        Args:
            file_path: Path to analyzed file (unused, mappings come from context)
            analysis_context: Results from other analyzers (imports, strings, etc.)
            
        Returns:
            {
                "techniques": [
                    {
                        "id": "T1055",
                        "name": "Process Injection",
                        "tactic": "Defense Evasion",
                        "evidence": ["VirtualAllocEx", "WriteProcessMemory"],
                        "confidence": "high"
                    }
                ],
                "tactics_summary": {"Defense Evasion": 3, "Execution": 1},
                "risk_indicators": [...]
            }
        """
        context = analysis_context or {}
        techniques: Dict[str, Dict[str, Any]] = {}

        # Map from PE imports
        pe_data = context.get("pe_analyzer", {})
        if pe_data and pe_data.get("success"):
            pe_results = pe_data.get("data", {})
            imports = pe_results.get("imports", [])
            
            for dll_info in imports:
                for func_name in dll_info.get("functions", []):
                    if func_name in self.IMPORT_MAPPINGS:
                        tech_id, tech_name, tactic = self.IMPORT_MAPPINGS[func_name]
                        self._add_technique(
                            techniques, tech_id, tech_name, tactic,
                            evidence=func_name, source="import"
                        )

        # Map from strings
        strings_data = context.get("strings_extractor", {})
        if strings_data and strings_data.get("success"):
            strings_results = strings_data.get("data", {})
            all_strings = strings_results.get("ascii_strings", [])
            
            combined_text = " ".join(all_strings).lower()
            
            for pattern, (tech_id, tech_name, tactic) in self.STRING_MAPPINGS.items():
                if pattern.lower() in combined_text:
                    self._add_technique(
                        techniques, tech_id, tech_name, tactic,
                        evidence=pattern, source="string"
                    )

        # Map from YARA matches
        yara_data = context.get("yara_scanner", {})
        if yara_data and yara_data.get("success"):
            yara_results = yara_data.get("data", {})
            for match in yara_results.get("matches", []):
                tags = match.get("tags", [])
                rule_name = match.get("rule", "")
                
                # Try to map YARA tags to techniques
                self._map_yara_tags(techniques, tags, rule_name)

        # Build final output
        technique_list = sorted(
            techniques.values(),
            key=lambda t: len(t["evidence"]),
            reverse=True
        )

        # Calculate tactics summary
        tactics_summary = {}
        for tech in technique_list:
            tactic = tech["tactic"]
            tactics_summary[tactic] = tactics_summary.get(tactic, 0) + 1

        # Generate risk indicators
        risk_indicators = self._generate_risk_indicators(technique_list)

        self.logger.info(
            "MITRE mapping: %d techniques across %d tactics",
            len(technique_list), len(tactics_summary)
        )

        return {
            "techniques": technique_list,
            "total_techniques": len(technique_list),
            "tactics_summary": tactics_summary,
            "risk_indicators": risk_indicators,
        }

    def _add_technique(
        self, 
        techniques: Dict, 
        tech_id: str, 
        name: str, 
        tactic: str, 
        evidence: str, 
        source: str
    ):
        """Add or update a technique mapping with evidence."""
        if tech_id not in techniques:
            techniques[tech_id] = {
                "id": tech_id,
                "name": name,
                "tactic": tactic,
                "evidence": [],
                "sources": set(),
                "confidence": "low",
                "mitre_url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}",
            }

        tech = techniques[tech_id]
        if evidence not in tech["evidence"]:
            tech["evidence"].append(evidence)
        tech["sources"].add(source)

        # Update confidence based on evidence count and source diversity
        evidence_count = len(tech["evidence"])
        source_count = len(tech["sources"])

        if evidence_count >= 3 or source_count >= 2:
            tech["confidence"] = "high"
        elif evidence_count >= 2:
            tech["confidence"] = "medium"

        # Convert set to list for JSON serialization
        tech["sources"] = list(tech["sources"])

    def _map_yara_tags(self, techniques: Dict, tags: List[str], rule_name: str):
        """Map YARA rule tags to MITRE techniques."""
        tag_mappings = {
            "trojan": ("T1204", "User Execution", "Execution"),
            "ransomware": ("T1486", "Data Encrypted for Impact", "Impact"),
            "keylogger": ("T1056.001", "Keylogging", "Collection"),
            "backdoor": ("T1059", "Command and Scripting Interpreter", "Execution"),
            "cryptominer": ("T1496", "Resource Hijacking", "Impact"),
            "dropper": ("T1105", "Ingress Tool Transfer", "Command and Control"),
            "exploit": ("T1203", "Exploitation for Client Execution", "Execution"),
            "webshell": ("T1505.003", "Web Shell", "Persistence"),
            "rootkit": ("T1014", "Rootkit", "Defense Evasion"),
            "worm": ("T1080", "Taint Shared Content", "Lateral Movement"),
            "rat": ("T1219", "Remote Access Software", "Command and Control"),
        }

        for tag in tags:
            tag_lower = tag.lower()
            if tag_lower in tag_mappings:
                tech_id, name, tactic = tag_mappings[tag_lower]
                self._add_technique(
                    techniques, tech_id, name, tactic,
                    evidence=f"YARA:{rule_name}", source="yara"
                )

    def _generate_risk_indicators(self, techniques: List[Dict]) -> List[str]:
        """Generate human-readable risk indicators from techniques."""
        indicators = []

        high_risk_tactics = {
            "Execution", "Persistence", "Privilege Escalation",
            "Defense Evasion", "Credential Access", "Impact"
        }

        tactics_found = set()
        for tech in techniques:
            tactics_found.add(tech["tactic"])

        dangerous_tactics = tactics_found.intersection(high_risk_tactics)

        if len(dangerous_tactics) >= 3:
            indicators.append("🔴 HIGH RISK: Multiple dangerous tactics detected")
        elif len(dangerous_tactics) >= 1:
            indicators.append("🟡 MEDIUM RISK: Suspicious tactics detected")

        if any(t["id"].startswith("T1055") for t in techniques):
            indicators.append("🔴 Process injection techniques detected")
        if any(t["id"] == "T1486" for t in techniques):
            indicators.append("🔴 Ransomware behavior indicators")
        if any(t["id"].startswith("T1497") for t in techniques):
            indicators.append("🟡 Anti-analysis / sandbox evasion techniques")
        if any(t["id"] == "T1496" for t in techniques):
            indicators.append("🟡 Cryptominer indicators detected")

        return indicators
