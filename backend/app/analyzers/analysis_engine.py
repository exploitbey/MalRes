# ============================================
# MalRes - Analysis Engine (Orchestrator)
# Coordinates all analyzers and manages the analysis pipeline
# ============================================

import json
import asyncio
import time
from datetime import datetime
from typing import Dict, Any, Optional, Callable, List

from backend.app.analyzers.hash_calculator import HashCalculator
from backend.app.analyzers.file_identifier import FileIdentifier
from backend.app.analyzers.pe_analyzer import PEAnalyzer
from backend.app.analyzers.elf_analyzer import ELFAnalyzer
from backend.app.analyzers.strings_extractor import StringsExtractor
from backend.app.analyzers.entropy_analyzer import EntropyAnalyzer
from backend.app.analyzers.yara_scanner import YaraScanner
from backend.app.analyzers.mitre_mapper import MitreMapper
from backend.app.utils.file_utils import secure_delete
from backend.app.utils.logging_config import get_logger
from backend.app.config import settings

logger = get_logger("engine")


class AnalysisEngine:
    """
    Orchestrates the complete analysis pipeline.
    
    Runs each analyzer in sequence, collects results, calculates risk score,
    and sends progress updates via callback (WebSocket).
    
    Error isolation: If one analyzer fails, the rest continue.
    """

    # Analysis pipeline steps (order matters)
    STEPS = [
        ("hash_calculator", "Calculating file hashes...", 10),
        ("file_identifier", "Identifying file type...", 20),
        ("pe_analyzer", "Analyzing PE structure...", 35),
        ("elf_analyzer", "Analyzing ELF structure...", 35),
        ("strings_extractor", "Extracting strings...", 50),
        ("entropy_analyzer", "Calculating entropy...", 65),
        ("yara_scanner", "Scanning YARA rules...", 80),
        ("mitre_mapper", "Mapping MITRE ATT&CK...", 90),
    ]

    def __init__(self):
        # Initialize all analyzers
        self.analyzers = {
            "hash_calculator": HashCalculator(),
            "file_identifier": FileIdentifier(),
            "pe_analyzer": PEAnalyzer(),
            "elf_analyzer": ELFAnalyzer(),
            "strings_extractor": StringsExtractor(),
            "entropy_analyzer": EntropyAnalyzer(),
            "yara_scanner": YaraScanner(),
            "mitre_mapper": MitreMapper(),
        }

    async def run_analysis(
        self,
        file_path: str,
        original_filename: str,
        progress_callback: Optional[Callable] = None
    ) -> Dict[str, Any]:
        """
        Execute the complete analysis pipeline.
        
        Args:
            file_path: Path to the file to analyze
            original_filename: Original filename for display
            progress_callback: Optional async function for progress updates
                               Signature: async callback(step, status, message, percent)
        
        Returns:
            Complete analysis results dictionary
        """
        start_time = time.time()
        results = {}
        file_type = None

        logger.info("=" * 60)
        logger.info("ANALYSIS STARTED: %s", original_filename)
        logger.info("=" * 60)

        try:
            for step_name, step_message, progress_pct in self.STEPS:
                # Send progress update
                if progress_callback:
                    await progress_callback(step_name, "running", step_message, progress_pct)

                # Skip PE analyzer for non-PE files
                if step_name == "pe_analyzer" and file_type and file_type != "PE":
                    results[step_name] = {
                        "analyzer": step_name,
                        "success": True,
                        "data": {"skipped": True, "reason": f"File type is {file_type}, not PE"},
                        "duration_seconds": 0
                    }
                    continue

                # Skip ELF analyzer for non-ELF files
                if step_name == "elf_analyzer" and file_type and file_type != "ELF":
                    results[step_name] = {
                        "analyzer": step_name,
                        "success": True,
                        "data": {"skipped": True, "reason": f"File type is {file_type}, not ELF"},
                        "duration_seconds": 0
                    }
                    continue

                # MITRE mapper needs context from other analyzers
                if step_name == "mitre_mapper":
                    analyzer = self.analyzers[step_name]
                    result = await analyzer.run(file_path)
                    # Re-run with context for better mapping
                    if result["success"]:
                        result["data"] = await analyzer.analyze(
                            file_path, 
                            analysis_context=results
                        )
                    results[step_name] = result
                else:
                    # Run the analyzer
                    result = await self.analyzers[step_name].run(file_path)
                    results[step_name] = result

                # Track file type for conditional analysis
                if step_name == "file_identifier" and result.get("success"):
                    file_type = result.get("data", {}).get("file_type")

                # Send completion update
                status = "completed" if result.get("success") else "failed"
                if progress_callback:
                    await progress_callback(step_name, status, step_message, progress_pct)

            # Calculate overall risk score
            risk_score = self._calculate_risk_score(results)

            # Build final results
            total_duration = round(time.time() - start_time, 3)

            final_results = {
                "file_info": {
                    "original_filename": original_filename,
                    "file_type": file_type or "Unknown",
                },
                "risk_score": risk_score,
                "risk_level": self._risk_level(risk_score),
                "analysis_results": results,
                "analysis_duration_seconds": total_duration,
                "analyzer_versions": {
                    name: {"name": a.name, "description": a.description}
                    for name, a in self.analyzers.items()
                },
                "warnings": self._collect_warnings(results),
                "timestamp": datetime.utcnow().isoformat(),
            }

            # Send completion progress
            if progress_callback:
                await progress_callback(
                    "complete", "completed",
                    f"Analysis complete! Risk score: {risk_score}/10.0",
                    100
                )

            logger.info(
                "ANALYSIS COMPLETE: %s | Duration: %.3fs | Risk: %.1f/10",
                original_filename, total_duration, risk_score
            )

            return final_results

        except Exception as e:
            logger.error("Analysis pipeline failed: %s", str(e), exc_info=True)
            if progress_callback:
                await progress_callback("error", "failed", str(e), 0)
            raise

        finally:
            # Auto-delete uploaded file after analysis (security measure)
            if settings.AUTO_DELETE_FILES:
                deleted = secure_delete(file_path)
                if deleted:
                    logger.info("Auto-deleted analyzed file: %s", file_path)

    def _calculate_risk_score(self, results: Dict[str, Any]) -> float:
        """
        Calculate an overall risk score (0.0 - 10.0) based on all findings.
        Higher score = more likely malicious.
        """
        score = 0.0

        # --- PE Analysis Findings ---
        pe_data = results.get("pe_analyzer", {})
        if pe_data.get("success") and pe_data.get("data"):
            pe = pe_data["data"]
            if not pe.get("skipped"):
                # Packer detection
                if pe.get("packer_detection", {}).get("is_packed"):
                    score += 2.0
                
                # Suspicious imports
                suspicious_count = len(pe.get("suspicious_imports", []))
                score += min(suspicious_count * 0.3, 2.5)

                # TLS callbacks
                if pe.get("tls_callbacks", {}).get("has_tls_callbacks"):
                    score += 1.0

                # RWX sections
                for section in pe.get("sections", []):
                    if section.get("is_executable") and section.get("is_writable"):
                        score += 1.0
                        break

        # --- Entropy ---
        entropy_data = results.get("entropy_analyzer", {})
        if entropy_data.get("success") and entropy_data.get("data"):
            if entropy_data["data"].get("is_likely_packed"):
                score += 1.5

        # --- YARA Matches ---
        yara_data = results.get("yara_scanner", {})
        if yara_data.get("success") and yara_data.get("data"):
            match_count = yara_data["data"].get("total_matches", 0)
            score += min(match_count * 1.0, 3.0)

        # --- Strings ---
        strings_data = results.get("strings_extractor", {})
        if strings_data.get("success") and strings_data.get("data"):
            suspicious_count = len(strings_data["data"].get("suspicious_strings", []))
            score += min(suspicious_count * 0.2, 1.5)

        # --- MITRE ---
        mitre_data = results.get("mitre_mapper", {})
        if mitre_data.get("success") and mitre_data.get("data"):
            techniques_count = mitre_data["data"].get("total_techniques", 0)
            score += min(techniques_count * 0.2, 1.5)

        # Cap at 10.0
        return round(min(score, 10.0), 1)

    def _risk_level(self, score: float) -> str:
        """Convert numeric risk score to human-readable level."""
        if score <= 2.0:
            return "LOW"
        elif score <= 5.0:
            return "MEDIUM"
        elif score <= 7.5:
            return "HIGH"
        else:
            return "CRITICAL"

    def _collect_warnings(self, results: Dict[str, Any]) -> List[str]:
        """Collect all warnings from all analyzers."""
        warnings = []

        for analyzer_name, result in results.items():
            if result.get("success") and result.get("data"):
                data = result["data"]
                if isinstance(data, dict):
                    # Collect warnings arrays
                    if "warnings" in data and isinstance(data["warnings"], list):
                        warnings.extend(data["warnings"])
                    # Collect single warning strings
                    if "warning" in data and data["warning"]:
                        warnings.append(data["warning"])

        return warnings


# Global engine instance
analysis_engine = AnalysisEngine()
